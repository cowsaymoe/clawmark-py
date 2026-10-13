"""Resumable extraction, deterministic C emission, and diagnostic-driven repair."""

import copy
import json
import logging
import os
import re
import shutil
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import asdict
from pathlib import Path
from typing import Dict, List, Optional

from clawmark.validation import compiler as validator
from clawmark.backends.base import (
    BackendHealth,
    BackendFailure,
    BackendMetrics,
    CompatibleExportBackend,
    EvidenceBackend,
    InputPreparationBackend,
    SymbolBackend,
)
from clawmark.backends.symbol_files import (
    symbol_provenance,
    symbol_source_histogram,
)
from clawmark.backends.packing import is_upx_packed_pe
from clawmark.backends.errors import (
    BackendError,
    Cancelled,
    ResourceLimit,
    UnsupportedOperation,
    failure_details,
)
from clawmark.inputs import (
    INPUT_POLICY,
    InputCorruptError,
    input_snapshot,
)
from clawmark.reconstruction.context import (
    dependency_order,
    index_extraction,
    pack_context,
)
from clawmark.validation.quality import mismatch_keys, quality_report
from clawmark.validation.source_evidence import source_facts
from clawmark.llm.analyzer import AIAnalyzer
from clawmark.llm.runtime import (
    BudgetExhausted,
    PromptLimits,
    PromptTooLarge,
    ProviderRequestFailed,
    ProviderUnavailable,
    RequestLedger,
)
from clawmark.reconstruction.store import (
    ReconstructionStore,
    atomic_json,
    file_hash,
    fingerprint,
    output_inventory,
    publish_output,
    verify_output,
)
from clawmark.reconstruction.repair_guard import preserves_operations
from clawmark.reconstruction.naming import NamingLimits, NamingPass


PIPELINE_VERSION = 18
EXTRACTION_SCHEMA = 2


class ReconstructionPipeline:
    def __init__(self, reconstructor, ai_factory=None):
        self.owner = reconstructor
        self.backend = reconstructor.backend
        self.ai_factory = ai_factory
        self.logger = logging.getLogger(__name__)
        self.ai = reconstructor.ai
        self.header_overrides: Dict[str, str] = {}
        self.repair_notes: List[Dict] = []
        self.naming_summary: Dict = {"enabled": False}
        self.native_recovery: Dict = {}
        # Always a complete record, so a backend that cannot consume a
        # symbol file reports that rather than leaving the key missing.
        self.symbols: Dict = symbol_provenance(None)
        self.input_limitations: List[Dict] = []
        self.run_id = uuid.uuid4().hex
        self.extraction_stats = {
            "binary_cache_hits": 0,
            "function_cache_hits": 0,
            "compatible_cache_hits": 0,
            "decompilations": 0,
            "failures": 0,
        }

    def _analyzer(self):
        if self.ai is None:
            if self.ai_factory is None:
                raise ValueError("AI naming and repairs need a configured provider")
            try:
                self.ai = self.ai_factory()
            except (ValueError, ImportError, FileNotFoundError):
                self.ledger.failed_job(permanent=True)
                raise
        self.ai.ledger = self.ledger
        self.ai.prompt_limits = self.prompt_limits
        return self.ai

    def run(
        self,
        file_path: str,
        output_dir: str,
        decompiler: str,
        rename: bool,
        repair: bool,
        single_file: bool,
        force: bool,
        resume: bool,
        cache_dir: str,
        min_function_size: int,
        max_llm_calls: int,
        llm_workers: int,
        allow_partial: bool,
        plan_only: bool = False,
        evidence: str = "basic",
        max_evidence_functions: int = 100,
    ) -> bool:
        from clawmark.reconstruction.writer import _unsafe_force_output_reason

        started = time.monotonic()
        store = None
        workspace = None
        inputs = ExitStack()
        output_ready = False
        previous_complete = False
        publication_started = False
        self.ledger = RequestLedger(max_llm_calls)
        self.plan_only = plan_only
        self.evidence_mode = evidence
        self.max_evidence_functions = max_evidence_functions
        self.prompt_limits = (
            self.ai.prompt_limits
            if self.ai is not None
            else PromptLimits(
                request_bytes=int(os.getenv("MAX_PROMPT_BYTES", "48000")),
                context_bytes=int(os.getenv("MAX_CONTEXT_BYTES", "8000")),
                string_bytes=int(os.getenv("MAX_CONTEXT_STRING_BYTES", "256")),
            )
        )
        self.model_identity = {
            "provider": os.getenv("AI_PROVIDER", "huggingface"),
            "model": self.ai.model_name
            if self.ai is not None
            else os.getenv("AI_MODEL") or AIAnalyzer.DEFAULT_MODEL,
            "endpoint": fingerprint(os.getenv("AI_BASE_URL", "default")),
            "cli": fingerprint(os.getenv("AI_CLI_PATH", "default")),
            "limits": asdict(self.prompt_limits),
        }
        self.repair_identity = {
            **self.model_identity,
            "prompt": fingerprint(AIAnalyzer.REPAIR_PROMPT),
        }
        try:
            if llm_workers < 1 or min_function_size < 0:
                raise ValueError(
                    "Workers must be positive and minimum size nonnegative"
                )
            if evidence not in ("basic", "selective") or max_evidence_functions < 0:
                raise ValueError(
                    "Evidence must be basic or selective, with a nonnegative function limit"
                )
            source = Path(file_path).resolve(strict=True)
            output = Path(output_dir).absolute()
            cache = Path(cache_dir).resolve()
            if not source.is_file():
                raise ValueError("Input must be a binary file")
            self.input_snapshot = inputs.enter_context(input_snapshot(source))
            if is_upx_packed_pe(str(self.input_snapshot.path)):
                self.input_limitations = [
                    {
                        "kind": "packed_input",
                        "packer": "UPX",
                        "reason": "Only the unpacking stub is available; the compressed application is not analyzed",
                    }
                ]
                if not allow_partial:
                    raise ValueError(
                        "UPX-packed PE detected. Statically unpack a copy with UPX, then "
                        "scan that copy; see docs/guides/GHIDRA.md. --allow-partial "
                        "only accepts analysis of the packed stub, not the application."
                    )
                print(
                    "Partial reconstruction explicitly enabled: UPX compressed "
                    "application is not analyzed."
                )
            reason = _unsafe_force_output_reason(str(source), str(output))
            if reason:
                raise ValueError(f"Unsafe output directory: {reason}")
            if (
                cache == output.resolve()
                or cache in output.resolve().parents
                or output.resolve() in cache.parents
            ):
                raise ValueError("Cache and output directories must not overlap")
            if output.is_symlink():
                raise ValueError("Output directory must not be a symlink")
            if output.exists() and not (force or resume):
                raise ValueError("Output already exists; use --resume or --force")
            if output.exists() and not output.is_dir():
                raise ValueError("Output must be a directory")

            store = ReconstructionStore(str(cache))
            self.store = store
            binary_hash = self.input_snapshot.sha256
            if isinstance(self.backend, InputPreparationBackend):
                inputs.enter_context(self.backend.prepare_input(self.input_snapshot))
            if isinstance(self.backend, SymbolBackend):
                self.symbols = self.backend.get_symbol_provenance()
            applied = self.symbols.get("applied")
            self.input_verification = {
                "binary": self.input_snapshot.verification_record(),
                "symbol_file": applied.get("input_verification") if applied else None,
            }
            backend_identity = self.backend.identity()
            self.deep_analysis = backend_identity["backend"] == "radare2" and os.getenv(
                "RECONSTRUCTION_DEEP_ANALYSIS", "false"
            ).lower() in ("true", "1", "yes")
            identities = [backend_identity]
            if isinstance(self.backend, CompatibleExportBackend):
                identities.extend(
                    self.backend.compatible_export_identities(backend_identity)
                )
            self.extraction_keys = [
                fingerprint(
                    {
                        "binary": binary_hash,
                        "backend": identity,
                        "decompiler": decompiler,
                        "schema": EXTRACTION_SCHEMA,
                        "deep": self.deep_analysis,
                        "input_policy": INPUT_POLICY,
                    }
                )
                for identity in identities
            ]
            self.extraction_key = self.extraction_keys[0]
            output_key = fingerprint(str(output.resolve()))
            with store.lock(output_key), store.lock(self.extraction_key):
                saved_output = store.get("output", output_key)
                if output.exists() and resume and not force:
                    if (
                        saved_output is None
                        or saved_output["binary_hash"] != binary_hash
                    ):
                        raise ValueError("No matching output checkpoint; use --force")
                    verify_output(
                        str(output),
                        saved_output["inventory"],
                        saved_output.get("previous_inventory"),
                    )
                if output.exists() and force:
                    shutil.rmtree(output)
                output.mkdir(parents=True, exist_ok=True)
                destination = output
                if saved_output is not None and not force:
                    try:
                        previous_complete = (
                            json.loads(
                                (destination / "MANIFEST.json").read_text(
                                    encoding="utf-8"
                                )
                            )
                            .get("coverage", {})
                            .get("complete", False)
                        )
                    except (OSError, ValueError):
                        previous_complete = False
                store.put(
                    "output",
                    output_key,
                    {
                        "binary_hash": binary_hash,
                        "inventory": output_inventory(str(destination)),
                    },
                )
                # Drafts are disposable; expensive native/model work lives in
                # the persistent store. Use the system temporary filesystem so
                # WSL drafts avoid drive-mount latency and Windows file locks.
                workspace = tempfile.TemporaryDirectory(prefix="clawmark-draft-")
                output = Path(workspace.name)
                output_ready = True
                print(
                    f"Reconstructing {source.name} with {backend_identity['backend']}"
                )

                # Step 1: extract immutable facts, reusing completed functions.
                with self.ledger.stage("extraction"):
                    extracted = self._extract(str(self.input_snapshot.path), decompiler)
                    self.backend.close()
                extracted["binary_info"]["file_hash"] = binary_hash
                extracted["binary_info"]["file_name"] = source.name
                # Read PE startup from the binary, including on cached runs.
                # DLL exports make native external-entry enumeration ambiguous.
                from clawmark.backends.pe import pe_image_info

                extracted["binary_info"].update(
                    pe_image_info(
                        str(self.input_snapshot.path),
                        extracted["binary_info"].get("image_base"),
                    )
                )
                from clawmark.validation.target import (
                    type_namespace,
                    rewrite_type_names,
                )
                from clawmark.reconstruction.symbols import prepare_import_symbols
                from clawmark.reconstruction.recovery import (
                    global_type_declaration,
                    recover_native_references,
                )

                extracted["imports"], extracted["functions"] = prepare_import_symbols(
                    extracted["imports"], extracted["functions"]
                )
                recover_native_references(extracted)

                native_declarations = sorted(
                    {
                        global_type_declaration(record)
                        if kind == "source_globals"
                        else record["declaration"]
                        for body in extracted["bodies"].values()
                        for kind in ("source_types", "source_objects", "source_globals")
                        for record in body.get("evidence", {}).get(kind, [])
                    }
                )
                extracted["types"], extracted["type_renames"] = type_namespace(
                    [*extracted["types"], *native_declarations],
                    extracted["imports"],
                    extracted.get("layouts", {}),
                )
                extracted["imports"] = [
                    {
                        **item,
                        "signature": rewrite_type_names(
                            item.get("signature", ""), extracted["type_renames"]
                        ),
                    }
                    for item in extracted["imports"]
                ]
                if extracted["decompiler"] == "binaryninja":
                    from clawmark.reconstruction.binaryninja import (
                        normalize_annotations,
                    )

                    extracted["types"] = [
                        normalize_annotations(item) for item in extracted["types"]
                    ]
                    for item in extracted["imports"]:
                        item["signature"] = normalize_annotations(item["signature"])
                index_extraction(store, self.extraction_key, extracted)

                # Step 2: normalize shared identities/declarations before bodies.
                with self.ledger.stage("normalization"):
                    decompiled, rename_map, skipped, strings, objects = self._normalize(
                        extracted, min_function_size
                    )
                from clawmark.reconstruction.recovery import recovery_summary

                self.native_recovery = recovery_summary(decompiled)
                if self.native_recovery["decompile_recoveries"]:
                    print(
                        f"Native decompile recovery: {len(self.native_recovery['decompile_recoveries'])} "
                        "functions retained explicit stack memory"
                    )
                for role in self.native_recovery["roles"]:
                    print(f"Native startup role: {role['role']} at {role['address']}")
                if (
                    self.native_recovery["indirect_call_casts"]
                    or self.native_recovery["typed_global_references"]
                    or self.native_recovery["tail_return_signatures"]
                    or self.native_recovery["stack_pointer_references"]
                    or self.native_recovery["import_function_references"]
                ):
                    print(
                        f"Native type recovery: {self.native_recovery['indirect_call_casts']} callback casts; "
                        f"{self.native_recovery['typed_global_references']} global references; "
                        f"{self.native_recovery['tail_return_signatures']} tail-return signatures; "
                        f"{self.native_recovery['stack_pointer_references']} stack references; "
                        f"{self.native_recovery['import_function_references']} import references"
                    )
                self.names = rename_map
                self.decompiled = decompiled
                self.extracted = extracted
                self.strings = strings
                self.objects = objects
                self.single_file = single_file
                self.skipped = skipped
                native_gaps = sum(bool(item["substantive"]) for item in skipped)
                request_model_work = allow_partial or not native_gaps
                model_work_reason = (
                    f"native extraction incomplete: {native_gaps} functions unavailable"
                    if not request_model_work
                    else None
                )
                if not request_model_work and not plan_only and (rename or repair):
                    self.repair_notes.append(
                        {"status": "model_work_skipped", "reason": model_work_reason}
                    )
                    print(
                        f"Model requests skipped: {model_work_reason}. "
                        "Completed naming decisions remain reusable."
                    )
                self.header_overrides = {}
                self.dependency_groups = dependency_order(
                    extracted["call_graph"],
                    {name: body["address"] for name, body in decompiled.items()},
                )
                self.job_rank = {
                    name: rank
                    for rank, group in enumerate(self.dependency_groups)
                    for name in group
                }
                self.naming_summary = {"enabled": rename and not plan_only}

                # Step 3: emit native declarations and preflight shared headers.
                with self.ledger.stage("emission"):
                    self._emit(output)
                    self._restore_header_repairs(output)
                with self.ledger.stage("preflight"):
                    preflight = self._validate(output, headers_only=True)
                    if self.header_overrides:
                        self.quality = self._quality(output, preflight)
                        preflight = self._recheck_restored_repairs(
                            output, preflight, headers_only=True
                        )

                # Step 4: reuse names, requesting missing decisions only after
                # native extraction is complete and shared headers pass.
                if rename and decompiled and not plan_only:
                    if preflight is not None and preflight.is_parseable:
                        before_naming = {
                            name: body["renamed_code"]
                            for name, body in decompiled.items()
                        }
                        with self.ledger.stage("naming"):
                            self._rename(
                                decompiled,
                                rename_map,
                                extracted,
                                llm_workers,
                                request_missing=request_model_work,
                            )
                        if not request_model_work:
                            self.naming_summary["skip_reason"] = model_work_reason
                        if any(
                            body["renamed_code"] != before_naming[name]
                            for name, body in decompiled.items()
                        ):
                            # A repaired prototype belongs to its original header
                            # revision. Reload repairs against the renamed export.
                            self.header_overrides = {}
                            with self.ledger.stage("emission"):
                                self._emit(output)
                                self._restore_header_repairs(output)
                    else:
                        reason = (
                            "shared header preflight failed"
                            if preflight is not None
                            else "shared header preflight unavailable: no C compiler"
                        )
                        if not request_model_work:
                            reason = f"{model_work_reason}; {reason}"
                        self.naming_summary["skip_reason"] = reason
                        self.repair_notes.append(
                            {"status": "naming_skipped", "reason": reason}
                        )
                        print(f"Naming skipped: {reason}.")

                # Step 5: restore body repairs and validate sources and evidence.
                with self.ledger.stage("emission"):
                    self._restore_body_repairs()
                    # Header repairs are already written by their restore
                    # method. Regenerate sources only if a body actually changed.
                    if any(data.get("was_rewritten") for data in decompiled.values()):
                        self._emit(output)

                with self.ledger.stage("validation"):
                    report = self._validate(output)
                    self.quality = self._quality(output, report)
                    # Accepted model work is reused only while its checked
                    # properties remain at least as sound as the base export.
                    report = self._recheck_restored_repairs(output, report)
                with self.ledger.stage("evidence"):
                    self._selective_evidence(str(self.input_snapshot.path))

                # Step 6: bounded repairs, with candidate validation before commit.
                if (
                    repair
                    and request_model_work
                    and not plan_only
                    and max_llm_calls
                    and report is not None
                    and report.parse_errors
                ):
                    with self.ledger.stage("repair"):
                        report = self._repair(output, report, llm_workers)

                # Step 7: publish provenance, coverage, diagnostics, and usage.
                with self.ledger.stage("reporting"):
                    self.quality = self._quality(output, report)
                    atomic_json(output / "QUALITY_REPORT.json", self.quality)
                    atomic_json(output / "EVIDENCE.json", self._evidence_packet())
                    self._write_repair_plan(output, report)
                    record = self._manifest(
                        source,
                        output,
                        backend_identity,
                        extracted,
                        report,
                        rename and not plan_only,
                        repair and not plan_only,
                    )
                    atomic_json(output / "MANIFEST.json", record)
                    self._write_report(output, report, record)
                self._save_metrics(output, started)
                self._verify_inputs()
                publication_started = True
                publish_output(
                    store, output_key, binary_hash, str(output), str(destination)
                )
                complete = (
                    record["coverage"]["complete"]
                    and not self.quality["summary"]["mismatch"]
                )
                print(
                    f"Emitted {len(decompiled)} functions; parseable: {record['coverage']['parseable_functions']}; "
                    f"provider attempts: {self.ledger.snapshot()['attempts']}/{max_llm_calls}"
                )
                if report is not None and report.type_errors:
                    print(
                        f"Unresolved C type/signature diagnostics: {len(report.type_errors)}; "
                        "see RECONSTRUCTION_REPORT.md."
                    )
                if not complete:
                    self._show_incomplete_reasons(report)
                    print(
                        f"Reconstruction incomplete; artifacts retained at {destination}"
                    )
                return complete or allow_partial
        except (Exception, KeyboardInterrupt) as error:
            reason = (
                "Interrupted; completed extraction and model decisions remain cached."
                if isinstance(error, (KeyboardInterrupt, Cancelled))
                else str(error)
            )
            self.logger.error("Reconstruction stopped: %s", reason)
            if output_ready and previous_complete and not publication_started:
                # A failed resume must not replace a validated export with an
                # empty or partly written draft. Keep its report/source hashes
                # together, and retain this invocation's usage in the cache.
                self._save_metrics(output, started)
                print(f"Previous completed export retained at {destination}")
                return False
            if output_ready:
                manifest_path = output / "MANIFEST.json"
                try:
                    previous = json.loads(manifest_path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    previous = {
                        "schema_version": 2,
                        "binary": {"file_path": str(source), "sha256": binary_hash},
                        "functions": [],
                        "skipped_functions": [],
                        "validation": None,
                    }
                previous.setdefault("coverage", {})["complete"] = False
                previous["failure"] = reason
                previous["failure_details"] = failure_details(error)
                atomic_json(manifest_path, previous)
                (output / "RECONSTRUCTION_REPORT.md").write_text(
                    f"# Reconstruction stopped\n\n{reason}\n\nCompleted artifacts remain cached.\n",
                    encoding="utf-8",
                )
                atomic_json(
                    output / "RECONSTRUCTION_STATUS.json",
                    {
                        "status": "interrupted"
                        if isinstance(error, (KeyboardInterrupt, Cancelled))
                        else "failed",
                        "error": reason,
                        "failure": failure_details(error),
                        "complete": False,
                    },
                )
                self._save_metrics(output, started)
                if store is not None:
                    publish_output(
                        store, output_key, binary_hash, str(output), str(destination)
                    )
            return False
        finally:
            try:
                self.backend.close()
            finally:
                try:
                    inputs.close()
                finally:
                    if store is not None:
                        store.close()
                    if workspace is not None:
                        workspace.cleanup()

    def _verify_inputs(self) -> None:
        if isinstance(self.backend, InputPreparationBackend):
            self.backend.verify_inputs()
        else:
            self.input_snapshot.verify()

    def _native_fact(self, stage: str, address: Optional[str] = None) -> Optional[Dict]:
        for extraction_key in self.extraction_keys:
            key = fingerprint([extraction_key, address]) if address else extraction_key
            cached = self.store.get(stage, key)
            if cached is not None:
                if cached.get("input_verification") != self.input_verification:
                    raise InputCorruptError(
                        "Cached native facts have different input identities"
                    )
                if extraction_key != self.extraction_key:
                    self.extraction_stats["compatible_cache_hits"] += 1
                return cached
        return None

    def _extract(self, source: str, decompiler: str) -> Dict:
        self._verify_inputs()
        cached = self._native_fact("extraction")
        if cached is not None:
            self.extraction_stats["binary_cache_hits"] += 1
            print("Reusing completed binary extraction")
            return cached
        timeout = int(os.getenv("ANALYSIS_TIMEOUT", "60"))
        if timeout < 1:
            raise ValueError("ANALYSIS_TIMEOUT must be positive")
        with self.backend.deadline(timeout):
            if not self.backend.open_binary(source, deep=self.deep_analysis):
                if isinstance(self.backend, BackendFailure):
                    self.backend.raise_last_failure()
                raise BackendError("Binary analysis did not complete")
        self._verify_inputs()
        if isinstance(self.backend, BackendMetrics):
            self.extraction_stats["native"] = self.backend.get_backend_metrics()
        if isinstance(self.backend, SymbolBackend):
            # Snapshot here: the backend is closed before the manifest.
            self.symbols = self.backend.get_symbol_provenance()
        metadata = self._native_fact("metadata")
        if metadata is None:
            with self.backend.deadline(timeout):
                info = self.backend.get_binary_info(source)
                functions = self.backend.get_functions_list()
                if not info or not functions:
                    raise RuntimeError("No usable binary metadata or functions")
                data_symbols = self.backend.get_data_symbols()
                sections = self.backend.get_sections()
                metadata = {
                    "input_verification": self.input_verification,
                    "binary_info": info,
                    "functions": functions,
                    "imports": self.backend.get_imports(),
                    "exports": self.backend.get_exports(),
                    "strings": self.backend.get_strings(),
                    "str_map": self.backend.get_string_flag_map(),
                    "types": self.backend.get_detected_types(),
                    "call_graph": self.backend.get_call_graph(functions),
                    "objects": self.owner._extract_data_objects(data_symbols, sections),
                    "layouts": self.backend.get_type_layouts()
                    if isinstance(self.backend, EvidenceBackend)
                    else {},
                }
            # A backend may swallow its timeout internally. Commit only after
            # the deadline context has verified the session is still healthy.
            self._verify_inputs()
            self.store.put("metadata", self.extraction_key, metadata)
        bodies, skipped = {}, []
        last_progress = time.monotonic()
        total = len(metadata["functions"])
        print(f"Exporting native C for {total} discovered functions")
        for index, function in enumerate(metadata["functions"]):
            if time.monotonic() - last_progress >= 30:
                print(
                    f"Native extraction: {index}/{total} functions checked; "
                    f"{self.extraction_stats['function_cache_hits']} reused; "
                    f"{self.extraction_stats['failures']} failed",
                    flush=True,
                )
                last_progress = time.monotonic()
            name, address = function["name"], function["address"]
            original = function.get("original_name", name)
            if original.startswith(("sym.imp.", "imp.", "reloc.")) or function.get(
                "is_import"
            ):
                skipped.append(
                    {
                        "name": original,
                        "address": address,
                        "size": function.get("size", 0),
                        "reason": "import trampoline",
                        "substantive": False,
                        "thunk_target": function.get("thunk_target"),
                    }
                )
                continue
            key = fingerprint([self.extraction_key, address])
            body = self._native_fact("function", address)
            if body is None:
                try:
                    self.extraction_stats["decompilations"] += 1
                    with self.backend.deadline(timeout):
                        code = self.backend.decompile_function(address, decompiler)
                        signature = self.backend.get_function_signature(address)
                    if not code or len(code.strip()) < 10:
                        if isinstance(self.backend, BackendFailure):
                            self.backend.raise_last_failure()
                        raise BackendError("decompiler produced no output")
                    body = {
                        "input_verification": self.input_verification,
                        "code": code,
                        "signature": signature,
                        "address": address,
                        "size": function.get("size", 0),
                        "info": function,
                        "evidence": self.backend.get_function_evidence(address)
                        if isinstance(self.backend, EvidenceBackend)
                        else {
                            "origin": "unsupported",
                            "address": address,
                            "gaps": [
                                {
                                    "kind": "unsupported",
                                    "reason": "backend evidence unavailable",
                                    "failure": failure_details(
                                        UnsupportedOperation(
                                            "backend evidence unavailable"
                                        )
                                    ),
                                }
                            ],
                        },
                    }
                    self.store.put("function", key, body)
                except Exception as error:
                    if isinstance(error, Cancelled):
                        raise
                    if (
                        isinstance(self.backend, BackendHealth)
                        and not self.backend.is_alive()
                    ):
                        # Preserve the originating category when a failed request
                        # also killed the session; completed functions stay cached.
                        raise error
                    self.extraction_stats["failures"] += 1
                    skipped.append(
                        {
                            "name": original,
                            "address": address,
                            "size": function.get("size", 0),
                            "reason": str(error),
                            "failure": failure_details(error),
                            "substantive": True,
                        }
                    )
                    continue
            else:
                self.extraction_stats["function_cache_hits"] += 1
            bodies[name] = body
        extracted = {
            **metadata,
            "bodies": bodies,
            "skipped": skipped,
            "decompiler": self.backend.active_decompiler,
        }
        if not any(item["substantive"] for item in skipped):
            self._verify_inputs()
            self.store.put("extraction", self.extraction_key, extracted)
        return extracted

    def _show_incomplete_reasons(
        self, report: Optional[validator.ValidationReport]
    ) -> None:
        """Surface actionable blockers instead of only a zero parseable count."""
        gaps = sum(bool(item["substantive"]) for item in self.skipped)
        if gaps:
            print(f"Functions not reconstructed: {gaps}; see the coverage report.")
        if report is not None and report.parse_errors:
            if any(not item.file.endswith(".c") for item in report.parse_errors):
                print("Shared header errors prevent source validation.")
            else:
                print(
                    f"Source files with syntax errors: {len(report.files_with_parse_errors)}."
                )
            for diagnostic in report.parse_errors[:3]:
                print(f"  {diagnostic.file}:{diagnostic.line}: {diagnostic.message}")
        oversized = [
            item
            for item in self.repair_notes
            if item.get("status") == "unavailable"
            and str(item.get("reason", "")).startswith("Complete request is ")
        ]
        if oversized:
            print(
                "Some repair requests exceeded MAX_PROMPT_BYTES; see REPAIR_PLAN.json."
            )
        for note in self._provider_failure_notes():
            print(note)

    def _provider_failure_notes(self) -> List[str]:
        """Report failed requests without copying credentials or provider payloads."""
        metrics = self.ledger.snapshot()
        failures = [item["error"] for item in metrics["requests"] if item["error"]]
        if not failures:
            return []
        notes = [
            f"Provider requests failed: {len(failures)} "
            f"({', '.join(sorted(set(failures)))}); see RECONSTRUCTION_METRICS.json."
        ]
        notes.extend(
            dict.fromkeys(
                item["error_hint"]
                for item in metrics["requests"]
                if item.get("error_hint")
            )
        )
        if metrics["stop_reason"]:
            notes.append("Model requests stopped: " + metrics["stop_reason"] + ".")
        return notes

    def _normalize(self, extracted: Dict, minimum: int):
        from clawmark.reconstruction.writer import (
            BUILTIN_TYPE_NAMES,
            ProjectWriter,
            RenameMap,
            canonicalize_function_definition,
            clean_decompiler_output,
            type_definition_names,
        )

        selected = {
            name: data
            for name, data in extracted["bodies"].items()
            if data["size"] >= minimum
        }
        # Allocate identities before consuming native call spans: two overloads
        # can have identical printed names even within one caller.
        rename_map = RenameMap()
        rename_map.set_imports(
            [
                name
                for item in extracted["imports"]
                for name in (item.get("name", ""), item.get("c_name", ""))
                if name
            ]
        )
        rename_map.set_import_aliases(extracted["imports"])
        rename_map.reserve_identifiers(BUILTIN_TYPE_NAMES)
        rename_map.reserve_identifiers(
            name
            for definition in extracted["types"]
            for name in type_definition_names(definition)
            if re.fullmatch(r"[A-Za-z_]\w*", name)
        )
        rename_map.reserve_identifiers(
            record["alias"]
            for body in extracted["bodies"].values()
            for kind in ("source_objects", "source_globals", "source_registers")
            for record in body.get("evidence", {}).get(kind, [])
        )
        rename_map.reserve_identifiers(
            f"ghidra_storage_at_{int(record['address'], 0):x}"
            for body in extracted["bodies"].values()
            for record in body.get("evidence", {}).get("source_globals", [])
        )
        rename_map.reserve_function_names(selected, extracted["functions"])
        key = fingerprint(
            [
                self.extraction_key,
                fingerprint(extracted["bodies"]),
                minimum,
                PIPELINE_VERSION,
                extracted.get("type_renames", {}),
                file_hash(str(Path(__file__).with_name("binaryninja.py")))
                if extracted["decompiler"] == "binaryninja"
                else None,
            ]
        )
        # The map is rebuilt cheaply from facts; normalized body artifacts remain
        # separate from naming and model-dependent results.
        cached = self.store.get("normalized", key)
        if cached is not None and not any(
            x["substantive"] for x in extracted["skipped"]
        ):
            decompiled = cached["bodies"]
        else:
            from clawmark.validation.target import rewrite_type_names
            from clawmark.reconstruction.symbols import (
                apply_native_source_tokens,
                native_import_call_targets,
            )

            call_targets = native_import_call_targets(extracted["functions"])
            call_targets.update(
                {
                    data["address"]: rename_map.default_function_name(name)
                    for name, data in selected.items()
                }
            )

            def normalize_body(data: Dict) -> Dict:
                evidence = data.get("evidence", {})
                if extracted["decompiler"] == "binaryninja":
                    from clawmark.reconstruction.binaryninja import (
                        local_token_bindings,
                        string_token_bindings,
                    )

                    evidence = local_token_bindings(evidence)
                    evidence = string_token_bindings(data["code"], evidence)
                code = apply_native_source_tokens(data["code"], evidence, call_targets)
                # Binary Ninja supplies plain source and typed bindings. Radare
                # flag spellings such as str.member are ordinary C field accesses
                # here, and stack0x... identifiers are not frame evidence.
                if extracted["decompiler"] != "binaryninja":
                    code = clean_decompiler_output(
                        code,
                        extracted["str_map"],
                        address_annotations=extracted["decompiler"] == "pdc",
                    )
                code = rewrite_type_names(code, extracted.get("type_renames", {}))
                return {**data, "code": code, "evidence": evidence}

            decompiled = {name: normalize_body(data) for name, data in selected.items()}
            if extracted["decompiler"] == "binaryninja":
                from clawmark.reconstruction.binaryninja import normalize_annotations

                for data in decompiled.values():
                    data["code"] = normalize_annotations(data["code"])
            self.store.put("normalized", key, {"bodies": decompiled})
        skipped = list(extracted["skipped"])
        skipped.extend(
            {
                "name": data["info"].get("original_name", name),
                "address": data["address"],
                "size": data["size"],
                "reason": f"smaller than explicit minimum {minimum}",
                "substantive": True,
            }
            for name, data in extracted["bodies"].items()
            if name not in decompiled
        )
        strings, objects = (
            copy.deepcopy(extracted["strings"]),
            copy.deepcopy(extracted["objects"]),
        )
        globals_map = ProjectWriter.allocate_global_identifiers(
            strings, objects, reserved=rename_map.reserved_identifiers
        )
        from clawmark.reconstruction.recovery import global_view_declarations

        extracted["types"].extend(
            global_view_declarations(extracted["bodies"], objects, strings)
        )
        if extracted["decompiler"] == "binaryninja":
            from clawmark.reconstruction.binaryninja import normalize_annotations

            extracted["types"] = [
                normalize_annotations(item) for item in extracted["types"]
            ]
        rename_map.add_global_renames(globals_map)
        rename_map.reserve_identifiers(
            item.get("c_name", "") for item in [*strings, *objects]
        )
        for name, data in decompiled.items():
            data["code"] = canonicalize_function_definition(
                data["code"], rename_map.default_function_name(name)
            )
        self.owner._resolve_ambiguous_call_sites(
            decompiled, extracted["call_graph"], extracted["functions"], rename_map
        )
        self.owner._backfill_renames(decompiled, rename_map)
        from clawmark.reconstruction.recovery import (
            startup_parameter_renames,
            startup_roles,
        )

        for name, role in startup_roles(extracted).items():
            if name not in decompiled:
                continue
            decompiled[name]["native_role"] = role
            parameters = startup_parameter_renames(decompiled[name]["code"], role)
            decompiled[name]["native_variable_renames"] = parameters
            native_names = RenameMap()
            native_names.add_variable_renames(name, parameters)
            decompiled[name]["code"] = native_names.apply_variable_renames(
                decompiled[name]["code"], name
            )
            recovered_name = role["role"]
            if (
                (rename_map.should_rename_function(name) or name in ("entry", "entry0"))
                and recovered_name not in rename_map.reserved_identifiers
                and recovered_name not in rename_map.function_renames.values()
            ):
                rename_map.add_function_rename(name, recovered_name)
        rename_map.resolve_conflicts()
        for name, data in decompiled.items():
            data["renamed_code"] = rename_map.apply_function_renames(
                rename_map.apply_global_renames(data["code"])
            )
        return decompiled, rename_map, skipped, strings, objects

    def _context(
        self, code: str, extracted: Dict, name: str = "", diagnostics: str = ""
    ) -> str:
        records = self.store.context_records(
            self.extraction_key, name, re.findall(r"[A-Za-z_]\w*", diagnostics)
        )
        return pack_context(
            extracted["binary_info"],
            records,
            diagnostics,
            self.prompt_limits.context_bytes,
            self.prompt_limits.string_bytes,
        )

    def _evidence_packet(self) -> Dict:
        return {
            "schema_version": 1,
            "input_verification": self.input_verification,
            "extraction_key": self.extraction_key,
            "binary": self.extracted["binary_info"],
            "functions": self.extracted["functions"],
            "imports": self.extracted["imports"],
            "layouts": self.extracted.get("layouts", {}),
            "type_renames": self.extracted.get("type_renames", {}),
            "packets": {
                body["address"]: body.get("evidence", {})
                for body in self.decompiled.values()
            },
            "selective": self.__dict__.get("selective_packets", {}),
        }

    def _quality(
        self, output: Path, report: Optional[validator.ValidationReport]
    ) -> Dict:
        hashes = {
            str(path.relative_to(output)): file_hash(str(path))
            for path in sorted(output.rglob("*"))
            if path.is_file() and path.suffix in (".c", ".h")
        }
        if report is not None and any(
            not diagnostic.file.endswith(".c") for diagnostic in report.parse_errors
        ):
            ast = {
                "functions": {},
                "gaps": [
                    {
                        "kind": "unavailable",
                        "reason": "shared declarations block source AST checks",
                    }
                ],
            }
        else:
            ast = source_facts(output, self.extracted["binary_info"], self.store)
        return quality_report(
            self.decompiled, self.names, ast, hashes, self._evidence_packet()
        )

    def _recheck_restored_repairs(
        self,
        output: Path,
        candidate_report: Optional[validator.ValidationReport],
        *,
        headers_only: bool = False,
    ) -> Optional[validator.ValidationReport]:
        repaired = {
            name: body["renamed_code"]
            for name, body in self.decompiled.items()
            if body.get("was_rewritten")
        }
        headers = dict(self.header_overrides)
        if not repaired and not headers:
            return candidate_report
        candidate_quality = self.quality
        for name in repaired:
            self.decompiled[name]["renamed_code"] = self.original_bodies[name]
        self.header_overrides = {}
        self._emit(output)
        baseline_report = self._validate(output, headers_only=headers_only)
        baseline = self._quality(output, baseline_report)
        compatible = mismatch_keys(candidate_quality) <= mismatch_keys(baseline)
        if candidate_report is None or baseline_report is None:
            compatible = False
        else:
            compatible = compatible and {
                (d.file, d.message) for d in candidate_report.parse_errors
            } <= {(d.file, d.message) for d in baseline_report.parse_errors}
        if compatible:
            self.header_overrides = headers
            for name, code in repaired.items():
                self.decompiled[name]["renamed_code"] = code
        else:
            for name in repaired:
                self.decompiled[name]["was_rewritten"] = False
            self.repair_notes.append(
                {
                    "status": "rejected",
                    "reason": "cached repairs failed current verification",
                }
            )
        self._emit(output)
        self.quality = candidate_quality if compatible else baseline
        if not headers_only:
            self._refresh_dependencies()
        return candidate_report if compatible else baseline_report

    def _selective_evidence(self, source: str) -> None:
        self.selective_packets = {}
        if self.evidence_mode != "selective":
            return
        candidates = sorted(
            self.quality["functions"],
            key=lambda row: (
                not any(check["status"] == "mismatch" for check in row["checks"]),
                int(row["address"], 0),
            ),
        )
        queried, selected, opened = 0, 0, False
        backend_failure = None
        retryable_gaps = {"query_failed", "backend_unavailable"}
        try:
            for row in candidates:
                address = row["address"]
                if not any(check["status"] != "pass" for check in row["checks"]):
                    continue
                if selected >= self.max_evidence_functions:
                    self.selective_packets[address] = {
                        "gaps": [
                            {
                                "kind": "limit",
                                "reason": "selective evidence function limit",
                                "failure": failure_details(
                                    ResourceLimit("selective evidence function limit")
                                ),
                            }
                        ]
                    }
                    continue
                selected += 1
                key = fingerprint(
                    [self.extraction_key, address, "normalized-evidence-v1"]
                )
                packet = self.store.get("selective-evidence", key)
                if packet is not None and any(
                    gap.get("kind") in retryable_gaps for gap in packet.get("gaps", [])
                ):
                    packet = None
                if packet is None:
                    if backend_failure is not None:
                        packet = {
                            "gaps": [
                                {
                                    "kind": "backend_unavailable",
                                    **backend_failure,
                                }
                            ]
                        }
                    elif not isinstance(self.backend, EvidenceBackend):
                        packet = {
                            "gaps": [
                                {
                                    "kind": "unsupported",
                                    "reason": "normalized evidence unavailable",
                                    "failure": failure_details(
                                        UnsupportedOperation(
                                            "normalized evidence unavailable"
                                        )
                                    ),
                                }
                            ]
                        }
                    else:
                        try:
                            if not opened:
                                if not self.backend.open_binary(
                                    source, deep=self.deep_analysis
                                ):
                                    if isinstance(self.backend, BackendFailure):
                                        self.backend.raise_last_failure()
                                    raise BackendError(
                                        "Binary analysis did not complete"
                                    )
                                opened = True
                            queried += 1
                            packet = self.backend.get_function_evidence(
                                address, normalized=True
                            )
                        except Exception as error:
                            if isinstance(error, Cancelled):
                                raise
                            packet = {
                                "gaps": [
                                    {
                                        "kind": "query_failed",
                                        "reason": str(error),
                                        "failure": failure_details(error),
                                    }
                                ]
                            }
                            if not opened or (
                                isinstance(self.backend, BackendHealth)
                                and not self.backend.is_alive()
                            ):
                                backend_failure = {
                                    "reason": str(error),
                                    "failure": failure_details(error),
                                }
                    if not any(
                        gap.get("kind") in retryable_gaps
                        for gap in packet.get("gaps", [])
                    ):
                        self.store.put("selective-evidence", key, packet)
                self.selective_packets[address] = packet
        finally:
            self.backend.close()
        self.extraction_stats["evidence_queries"] = queried

    def _write_repair_plan(self, output: Path, report) -> None:
        jobs = self._jobs(output, report) if report else []
        pending = []
        for job in jobs:
            context = self._context(
                job["source"], self.extracted, job["name"], job["diagnostics"]
            )
            # Exact prompt eligibility is still checked by AIAnalyzer before a
            # provider attempt. This preflight deliberately reserves overhead.
            byte_estimate = len(
                (
                    job["source"]
                    + context
                    + job["diagnostics"]
                    + AIAnalyzer.REPAIR_PROMPT
                ).encode("utf-8")
            )
            pending.append(
                {
                    "target": job["name"],
                    "header": job["header"],
                    "diagnostics": job["diagnostics"],
                    "estimated_prompt_bytes": byte_estimate,
                    "oversized": byte_estimate > self.prompt_limits.request_bytes,
                }
            )
        atomic_json(
            output / "REPAIR_PLAN.json",
            {
                "schema_version": 1,
                "plan_only": self.plan_only,
                "global_attempt_limit": self.ledger.limit,
                "attempts_used": self.ledger.snapshot()["attempts"],
                "estimate_basis": "prompt text plus full source, diagnostics, and bounded context; provider overhead excluded",
                "selected_jobs": pending,
                "native_recovery": self.native_recovery,
                "unresolved_type_diagnostics": len(report.type_errors)
                if report
                else None,
                "type_repair_policy": "Native evidence restores supported call and global types. Other type/signature conflicts remain explicit; model body repairs only insert missing terminators.",
                "dependency_groups": self.dependency_groups,
                "cache": self.extraction_stats,
                "extraction_gaps": self.skipped,
                "input_limitations": self.input_limitations,
                "quality": self.quality["summary"],
                "evidence_gaps": self.quality["gaps"],
            },
        )

    def _rename(
        self,
        bodies: Dict,
        names,
        extracted: Dict,
        workers: int,
        request_missing: bool = True,
    ):
        naming = NamingPass(
            store=self.store,
            extraction_key=self.extraction_key,
            model_identity=self.model_identity,
            prompt_limits=self.prompt_limits,
            naming_limits=NamingLimits(
                batch_functions=int(os.getenv("NAMING_BATCH_FUNCTIONS", "64")),
                output_tokens=int(os.getenv("NAMING_MAX_OUTPUT_TOKENS", "8000")),
            ),
            ledger=self.ledger,
            analyzer=self._analyzer,
        )
        try:
            naming.run(
                bodies,
                names,
                extracted,
                [name for group in self.dependency_groups for name in group],
                workers,
                request_missing=request_missing,
            )
        finally:
            self.naming_summary = {"enabled": True, **naming.summary}
            self.repair_notes.extend(naming.notes)

    def _body_key(self, name: str, source: str) -> str:
        return fingerprint(
            [
                PIPELINE_VERSION,
                self.repair_identity,
                self.extraction_key,
                self.decompiled[name]["address"],
                source,
                self.repair_dependencies,
            ]
        )

    def _refresh_dependencies(self):
        # Hash the shared registry once per revision, not once per function.
        self.repair_dependencies = fingerprint(
            [self.base_dependencies, self.header_overrides]
        )

    def _restore_body_repairs(self):
        self.base_dependencies = fingerprint(
            [
                self.original_headers,
                self.extracted["types"],
                {
                    key: data.get("signature", "")
                    for key, data in self.extracted["bodies"].items()
                },
            ]
        )
        self._refresh_dependencies()
        self.original_bodies = {
            name: data["renamed_code"] for name, data in self.decompiled.items()
        }
        for name, code in self.original_bodies.items():
            candidate = self.store.get("repair", self._body_key(name, code))
            if candidate and preserves_operations(code, candidate):
                self.decompiled[name]["renamed_code"] = candidate
                self.decompiled[name]["was_rewritten"] = True

    def _emit(self, output: Path):
        from clawmark.reconstruction.writer import ProjectWriter

        # This is an isolated draft, never the user's export. Layout or naming
        # changes must not leave obsolete translation units behind.
        for path in output.rglob("*"):
            if path.is_file() and path.suffix in (".c", ".h"):
                path.unlink()
        writer = ProjectWriter(str(output), self.extracted["binary_info"])
        self.groups = writer.compute_groups(
            self.decompiled, self.extracted["call_graph"], self.names
        )
        writer.write_project(
            self.groups,
            self.decompiled,
            self.names,
            self.extracted["imports"],
            self.single_file,
            strings=self.strings,
            data_objects=self.objects,
            detected_types=self.extracted["types"],
            exports=self.extracted["exports"],
            signatures={
                key: data.get("signature", "")
                for key, data in self.extracted["bodies"].items()
            },
            call_graph=self.extracted["call_graph"],
        )
        atomic_json(output / "TARGET.json", self.extracted["binary_info"])
        from clawmark.validation.target import compiler_flags, find_clang

        compiler = find_clang() or validator.find_c_compiler() or "cc"
        atomic_json(
            output / "compile_commands.json",
            [
                {
                    "directory": ".",
                    "file": str(path.relative_to(output)),
                    "arguments": [
                        "clang" if "clang" in Path(compiler).name else "cc",
                        *compiler_flags(
                            self.extracted["binary_info"],
                            clang="clang" in Path(compiler).name,
                        ),
                        "-Iinclude",
                        "-I.",
                        str(path.relative_to(output)),
                    ],
                }
                for path in sorted(output.rglob("*.c"))
            ],
        )
        for relative, content in self.header_overrides.items():
            (output / relative).write_text(content, encoding="utf-8")

    def _restore_header_repairs(self, output: Path):
        self.original_headers = {}
        for path in sorted(output.rglob("*.h")):
            relative = str(path.relative_to(output))
            source = path.read_text(encoding="utf-8")
            self.original_headers[relative] = source
            key = fingerprint(
                [
                    "header-v1",
                    self.repair_identity,
                    self.extraction_key,
                    relative,
                    source,
                ]
            )
            candidate = self.store.get("repair", key)
            if candidate and preserves_operations(source, candidate, header=True):
                self.header_overrides[relative] = candidate
                path.write_text(candidate, encoding="utf-8")

    def _validate(
        self, output: Path, *, headers_only: bool = False
    ) -> Optional[validator.ValidationReport]:
        try:
            return validator.validate_project(
                str(output), store=self.store, headers_only=headers_only
            )
        except validator.CompilerNotFound:
            return None

    def _source_spans(self, output: Path) -> Dict:
        from clawmark.reconstruction.writer import sanitize_comment_text

        markers = {
            f"/* Original: {sanitize_comment_text(name)} @ {sanitize_comment_text(data['address'])} */": name
            for name, data in self.decompiled.items()
        }
        spans = {}
        for path in sorted(output.rglob("*.c")):
            contents = path.read_text(encoding="utf-8").splitlines()
            for index, line in enumerate(contents, 1):
                name = markers.get(line)
                if name is not None:
                    count = len(self.decompiled[name]["renamed_code"].splitlines())
                    if (
                        contents[index : index + count]
                        != self.decompiled[name]["renamed_code"].splitlines()
                    ):
                        continue
                    spans[name] = {
                        "source_file": str(path.relative_to(output)),
                        "start_line": index + 1,
                        "end_line": index + count,
                    }
        return spans

    def _jobs(self, output: Path, report: validator.ValidationReport) -> List[Dict]:
        jobs = []
        by_file: Dict[str, List] = {}
        for diagnostic in report.parse_errors:
            by_file.setdefault(diagnostic.file, []).append(diagnostic)
        # Shared declaration failures poison all translation units. Repair those
        # first, and do not spend requests on their downstream cascades.
        for relative, diagnostics in sorted(by_file.items()):
            path = (output / relative).resolve()
            if (
                output.resolve() not in path.parents
                or path.suffix != ".h"
                or not path.is_file()
            ):
                continue
            source = path.read_text(encoding="utf-8")
            jobs.append(
                {
                    "name": relative,
                    "source": source,
                    "header": True,
                    "diagnostics": "\n".join(d.message for d in diagnostics),
                    "key": fingerprint(
                        [
                            "header-v1",
                            self.repair_identity,
                            self.extraction_key,
                            relative,
                            self.original_headers[relative],
                        ]
                    ),
                }
            )
        if jobs:
            return jobs
        spans = self._source_spans(output)
        for name, span in spans.items():
            diagnostics = [
                d
                for d in by_file.get(span["source_file"], [])
                if span["start_line"] <= d.line <= span["end_line"]
            ]
            if diagnostics:
                source = self.decompiled[name]["renamed_code"]
                jobs.append(
                    {
                        "name": name,
                        "source": source,
                        "header": False,
                        "diagnostics": "\n".join(d.message for d in diagnostics),
                        "key": self._body_key(name, self.original_bodies[name]),
                    }
                )
        return sorted(
            jobs,
            key=lambda job: (
                self.job_rank.get(job["name"], len(self.job_rank)),
                job["name"],
            ),
        )

    def _propose(self, job: Dict):
        try:
            return self.ai.repair_source(
                job["source"],
                job["diagnostics"],
                job["context"],
            ), None
        except Exception as error:
            return None, error

    def _repair(self, output: Path, report: validator.ValidationReport, workers: int):
        try:
            self._analyzer()
        except Exception as error:
            self.repair_notes.append({"reason": str(error), "status": "unavailable"})
            return report
        with ThreadPoolExecutor(max_workers=workers) as executor:
            unavailable = set()
            while report.parse_errors:
                jobs = []
                for job in self._jobs(output, report):
                    if job["key"] in unavailable:
                        continue
                    pending = self.store.get("proposal", job["key"])
                    if pending is not None and pending["source"] == job["source"]:
                        job["pending"] = pending["candidate"]
                        jobs.append(job)
                    elif self.store.claim_round(job["key"]):
                        jobs.append(job)
                    if len(jobs) >= workers:
                        break
                if not jobs:
                    break
                for job in jobs:
                    job["context"] = self._context(
                        job["source"], self.extracted, job["name"], job["diagnostics"]
                    )
                futures = [
                    (
                        job,
                        None
                        if "pending" in job
                        else executor.submit(self._propose, job),
                    )
                    for job in jobs
                ]
                stopped = False
                for job, future in futures:
                    candidate, error = (
                        (job["pending"], None) if future is None else future.result()
                    )
                    if isinstance(error, ProviderRequestFailed):
                        # Failed transport/authentication produced no candidate.
                        # Count the provider attempts, but leave this revision
                        # repairable after service or credentials recover.
                        self.store.release_round(job["key"])
                        unavailable.add(job["key"])
                        self.repair_notes.append(
                            {
                                "target": job["name"],
                                "status": "unavailable",
                                "reason": type(error.__cause__).__name__,
                            }
                        )
                        stopped = stopped or not self.ledger.can_schedule
                        continue
                    if isinstance(
                        error, (BudgetExhausted, ProviderUnavailable, PromptTooLarge)
                    ):
                        self.store.release_round(job["key"])
                        self.repair_notes.append(
                            {
                                "target": job["name"],
                                "status": "unavailable",
                                "reason": str(error),
                            }
                        )
                        unavailable.add(job["key"])
                        stopped = stopped or not isinstance(error, PromptTooLarge)
                        continue
                    if candidate:
                        self.store.put(
                            "proposal",
                            job["key"],
                            {"source": job["source"], "candidate": candidate},
                        )
                    accepted = False
                    if candidate and preserves_operations(
                        job["source"], candidate, header=job["header"]
                    ):
                        report, accepted = self._validate_candidate(
                            output, report, job, candidate
                        )
                    self.store.finish_job(
                        job["key"], "accepted" if accepted else "rejected"
                    )
                    self.store.delete("proposal", job["key"])
                    self.repair_notes.append(
                        {
                            "target": job["name"],
                            "status": "accepted" if accepted else "rejected",
                            "reason": type(error).__name__ if error else None,
                        }
                    )
                if stopped:
                    break
        return report

    def _validate_candidate(self, output: Path, report, job: Dict, candidate: str):
        old_headers = dict(self.header_overrides)
        old_code = None
        if job["header"]:
            self.header_overrides[job["name"]] = candidate
        else:
            old_code = self.decompiled[job["name"]]["renamed_code"]
            self.decompiled[job["name"]]["renamed_code"] = candidate
        accepted = False
        try:
            with tempfile.TemporaryDirectory(prefix="clawmark-candidate-") as directory:
                temporary = Path(directory)
                self._emit(temporary)
                checked = self._validate(temporary)
                quality = self._quality(temporary, checked)
            if checked is not None:
                previous = {(d.file, d.message) for d in report.parse_errors}
                remaining = {(d.file, d.message) for d in checked.parse_errors}
                accepted = (
                    len(checked.parse_errors) < len(report.parse_errors)
                    and remaining <= previous
                    and mismatch_keys(quality) <= mismatch_keys(self.quality)
                )
                if accepted:
                    report = checked
                    self.quality = quality
                    self.store.put("repair", job["key"], candidate)
                    if not job["header"]:
                        self.decompiled[job["name"]]["was_rewritten"] = True
                    self._emit(output)
                    self._refresh_dependencies()
        finally:
            if not accepted:
                self.header_overrides = old_headers
                if old_code is not None:
                    self.decompiled[job["name"]]["renamed_code"] = old_code
        return report, accepted

    def _manifest(
        self,
        source: Path,
        output: Path,
        backend: Dict,
        extracted: Dict,
        report,
        rename: bool,
        repair: bool,
    ) -> Dict:
        spans = self._source_spans(output)
        errors = set(report.files_with_parse_errors) if report is not None else set()
        global_error = report is None or any(not path.endswith(".c") for path in errors)
        records = []
        for name, data in self.decompiled.items():
            span = spans.get(name)
            parseable = (
                span is not None
                and not global_error
                and span["source_file"] not in errors
            )
            records.append(
                {
                    "emitted_name": self.names.function_renames[name],
                    "original_name": data["info"].get("original_name", name),
                    "address": data["address"],
                    "size": data["size"],
                    "ranges": data["info"].get("ranges", []),
                    "provenance": data["info"].get("provenance", {}),
                    "function_id": f"{extracted['binary_info']['file_hash']}:{data['address']}",
                    "image_offset": image_offset(
                        data["address"], extracted["binary_info"].get("image_base")
                    ),
                    "source_file": span["source_file"] if span else None,
                    "start_line": span["start_line"] if span else None,
                    "end_line": span["end_line"] if span else None,
                    "renamed_by_ai": name in self.names.ai_function_renames,
                    "variable_renames": self.names.variable_renames.get(name, {}),
                    "rewritten_by_ai": bool(data.get("was_rewritten")),
                    "native_role": data.get("native_role"),
                    "native_variable_renames": data.get("native_variable_renames", {}),
                    "disposition": "parseable" if parseable else "unresolved",
                }
            )
        substantive = [item for item in self.skipped if item["substantive"]]
        parseable = [item for item in records if item["disposition"] == "parseable"]
        coverage = {
            "discovered_functions": len(extracted["functions"]),
            "emitted_functions": len(records),
            "parseable_functions": len(parseable),
            "excluded_functions": len(self.skipped),
            "unresolved_functions": len(records) - len(parseable) + len(substantive),
            "discovered_bytes": covered_bytes(extracted["functions"]),
            "emitted_bytes": covered_bytes(records),
            "parseable_bytes": covered_bytes(parseable),
            "complete": bool(records)
            and report is not None
            and report.is_parseable
            and not substantive
            and not self.input_limitations
            and len(parseable) == len(records),
            "input_limitations": self.input_limitations,
            "byte_coverage_basis": "native_address_ranges"
            if backend["backend"] in ("ghidra", "binaryninja")
            else "function_address_extents",
        }
        info = extracted["binary_info"]
        validation = (
            None
            if report is None
            else {
                "compiler": report.compiler,
                "files_checked": report.files_checked,
                "parse_errors": len(report.parse_errors),
                "type_errors": len(report.type_errors),
                "is_parseable": report.is_parseable,
                "strict_success": not report.diagnostics,
                "target": report.target,
                "target_aware": report.target_verified,
                "cached_files": report.cached_files,
            }
        )
        files = {
            str(p.relative_to(output)): file_hash(str(p))
            for p in output.rglob("*")
            if p.is_file() and p.suffix in (".c", ".h")
        }
        return {
            # 5 records verified inputs; validation/upload.py gates on >= 3.
            "schema_version": 5,
            "input_verification": self.input_verification,
            "extraction_key": self.extraction_key,
            "binary": {
                "file_name": source.name,
                "file_path": str(source),
                "sha256": info["file_hash"],
                "architecture": info.get("architecture"),
                "format": info.get("format"),
                "entry_point": info.get("entry_point"),
                "entry_point_origin": info.get("entry_point_origin"),
                "pe": info.get("pe"),
                "bits": info.get("bits"),
                "endianness": info.get("endianness"),
                "image_base": info.get("image_base"),
                "language_id": info.get("language_id"),
                "compiler_spec": info.get("compiler_spec"),
            },
            "backend": backend,
            "symbols": {
                **self.symbols,
                # Recovered-name provenance, so the effect of applying a symbol
                # file is measurable rather than asserted.
                "symbol_sources": symbol_source_histogram(
                    [item["info"] for item in self.decompiled.values()]
                ),
            },
            "decompiler": extracted["decompiler"],
            "ai_model": self.model_identity["model"]
            if self.ledger.snapshot()["attempts"]
            or any(
                item["rewritten_by_ai"]
                or item["renamed_by_ai"]
                or item["variable_renames"]
                for item in records
            )
            or self.header_overrides
            else None,
            "ai_renaming_enabled": rename,
            "ai_rewrite_enabled": repair,
            "naming": self.naming_summary,
            "native_recovery": self.native_recovery,
            "functions": records,
            "skipped_functions": self.skipped,
            "validation": validation,
            "coverage": coverage,
            "source_hashes": files,
            "repair_outcomes": self.repair_notes,
            "quality": {
                "schema_version": 1,
                "report": "QUALITY_REPORT.json",
                "report_sha256": file_hash(str(output / "QUALITY_REPORT.json")),
                "evidence_sha256": file_hash(str(output / "EVIDENCE.json")),
                "target_sha256": file_hash(str(output / "TARGET.json")),
                "summary": self.quality["summary"],
            },
        }

    def _write_report(self, output: Path, report, record: Dict):
        text = (
            validator.render_report(report, record["binary"]["file_name"])
            if report
            else "# Reconstruction report\n\nValidation unavailable: no C compiler.\n"
        )
        text += (
            "\n## Binary coverage\n\n```json\n"
            + json.dumps(record["coverage"], indent=2)
            + "\n```\n"
        )
        text += "\nSyntax checks and repair guards do not prove semantic equivalence or scanner recall.\n"
        text += (
            "\n## Native recovery\n\n```json\n"
            + json.dumps(self.native_recovery, indent=2)
            + "\n```\n\nStartup roles and source types use native evidence; they are separate "
            "from AI edits. The recovered `main` keeps its decompiled ABI types. "
            "Callback types remain native inferences. Global views retain existing byte storage "
            "where its address and extent match; missing storage remains external. "
            "Other type/signature conflicts are retained in DIAGNOSTICS.json. "
            "Model body repairs only insert missing statement terminators; they do not "
            "guess missing arguments, change signatures, or reconstruct discarded source structure.\n"
        )
        text += (
            "\n## Naming\n\n```json\n"
            + json.dumps(self.naming_summary, indent=2)
            + "\n```\n\nNaming coverage is separate from extraction coverage. "
            "Unprocessed or uncertain names retain their recovered spelling. "
            "AI suggestions describe inferred roles, not recovered original identifiers.\n"
        )
        text += (
            "\n## Evidence checks\n\n"
            + json.dumps(self.quality["summary"], sort_keys=True)
            + "\n\nSee QUALITY_REPORT.json for individual checked properties and unknowns.\n"
        )
        provider_notes = self._provider_failure_notes()
        if provider_notes:
            text += (
                "\n## Model request failures\n\n" + "\n\n".join(provider_notes) + "\n"
            )
        (output / "RECONSTRUCTION_REPORT.md").write_text(text, encoding="utf-8")
        atomic_json(
            output / "RECONSTRUCTION_STATUS.json",
            {
                "status": "completed"
                if record["coverage"]["complete"]
                and not self.quality["summary"]["mismatch"]
                else "partial",
                "complete": record["coverage"]["complete"]
                and not self.quality["summary"]["mismatch"],
            },
        )
        if report is not None:
            atomic_json(
                output / "DIAGNOSTICS.json",
                [asdict(item) for item in report.diagnostics],
            )

    def _save_metrics(self, output: Path, started: float):
        metrics = self.ledger.snapshot()
        metrics["run_id"] = self.run_id
        metrics["extraction"] = dict(self.extraction_stats)
        metrics["naming"] = dict(self.naming_summary)
        metrics["native_recovery"] = dict(self.native_recovery)
        metrics["elapsed_seconds"] = time.monotonic() - started
        try:
            import resource

            metrics["peak_rss_kib"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            metrics["child_peak_rss_kib"] = resource.getrusage(
                resource.RUSAGE_CHILDREN
            ).ru_maxrss
        except ImportError:
            metrics["peak_rss_kib"] = None
        atomic_json(output / "RECONSTRUCTION_METRICS.json", metrics)
        # Exported metrics describe this invocation. Preserve every invocation
        # separately so a zero-call resume cannot erase earlier reported spend.
        self.store.put(
            "metrics",
            self.run_id,
            {
                **metrics,
                "model": self.model_identity,
                "extraction_key": self.extraction_key,
            },
        )


def covered_bytes(functions: List[Dict]) -> int:
    """Count the union of recovered address ranges, not overlapping sizes."""
    intervals = []
    for function in functions:
        if function.get("ranges"):
            intervals.extend(
                (int(span["start"], 0), int(span["end"], 0))
                for span in function["ranges"]
            )
        else:
            address = int(str(function["address"]), 0)
            intervals.append((address, address + max(0, function.get("size", 0))))
    total, end = 0, -1
    for start, stop in sorted(intervals):
        if stop > end:
            total += stop - max(start, end)
            end = stop
    return total


def image_offset(address: str, image_base: Optional[str]) -> Optional[str]:
    if image_base is None:
        return None
    difference = int(address, 0) - int(image_base, 0)
    return hex(difference) if difference >= 0 else None
