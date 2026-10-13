"""Offline reconstruction contracts. Fake providers never contact a service."""

import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from clawmark.llm.analyzer import AIAnalyzer
from clawmark.cli import ClawMarkAnalyzer
from clawmark.llm.runtime import (
    BudgetExhausted,
    Completion,
    PromptLimits,
    ProviderRequestFailed,
    RequestLedger,
)
from clawmark.reconstruction.store import (
    ReconstructionStore,
    fingerprint,
    publish_output,
    verify_output,
)
from clawmark.reconstruction.writer import ProjectWriter, Reconstructor, RenameMap
from clawmark.reconstruction.repair_guard import (
    apply_anchored_edits,
    preserves_operations,
)
from clawmark.validation.upload import validate_upload
from clawmark.validation import compiler as validator
from clawmark.zeropath import PackagingError, ScanResult, package_project
from clawmark.llm.provider import ClaudeCodeProvider, CodexProvider, LocalCliProvider


from tests.support import FakeBackend, codeview_pe, upx_pe_header
from clawmark.inputs import INPUT_POLICY


class RecordingProvider:
    def __init__(self, payload=None):
        self.payload = payload or {"edits": []}
        self.calls = []

    def chat(self, **kwargs):
        self.calls.append(kwargs)
        return Completion(json.dumps(self.payload), input_tokens=10, output_tokens=5)


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="clawmark-contract-")
        self.root = Path(self.temporary.name)
        self.binary = self.root / "input.bin"
        self.binary.write_bytes(b"static fixture")
        self.output = self.root / "out"
        self.cache = self.root / "cache"

    def tearDown(self):
        self.temporary.cleanup()

    def run_pipeline(self, backend=None, ai=None, **kwargs):
        backend = backend or FakeBackend()
        with contextlib.redirect_stdout(io.StringIO()):
            result = Reconstructor(backend, ai).run(
                str(self.binary), str(self.output), cache_dir=str(self.cache), **kwargs
            )
        return result, backend

    def manifest(self):
        return json.loads((self.output / "MANIFEST.json").read_text())

    def test_unchanged_export_is_written_once(self):
        with patch.object(
            ProjectWriter,
            "write_project",
            autospec=True,
            side_effect=ProjectWriter.write_project,
        ) as write:
            result, _ = self.run_pipeline(max_llm_calls=0)
        self.assertTrue(result)
        self.assertEqual(write.call_count, 1)

    def test_all_binary_reads_use_the_snapshot_and_reports_keep_original_path(self):
        original = self.binary.read_bytes()
        paths = []

        class ReplacingBackend(FakeBackend):
            def open_binary(inner, source, deep=False):
                paths.append(Path(source))
                self.assertNotEqual(Path(source), self.binary)
                self.binary.write_bytes(codeview_pe())
                self.assertEqual(Path(source).read_bytes(), original)
                return super().open_binary(source, deep)

        result, _ = self.run_pipeline(ReplacingBackend(), max_llm_calls=0)
        self.assertTrue(result)
        record = self.manifest()
        self.assertEqual(record["binary"]["file_path"], str(self.binary))
        self.assertEqual(
            record["binary"]["sha256"], hashlib.sha256(original).hexdigest()
        )
        self.assertIsNone(record["binary"]["pe"])
        verification = record["input_verification"]
        self.assertEqual(verification["binary"]["policy"], INPUT_POLICY)
        self.assertEqual(verification["binary"]["size_bytes"], len(original))
        self.assertEqual(
            json.loads((self.output / "EVIDENCE.json").read_text())[
                "input_verification"
            ],
            verification,
        )
        self.assertFalse(paths[0].exists())
        self.assertEqual(self.binary.read_bytes(), codeview_pe())

    def test_new_cache_namespace_leaves_historical_extraction_untouched(self):
        from clawmark.reconstruction.pipeline import EXTRACTION_SCHEMA

        backend = FakeBackend()
        old_key = fingerprint(
            {
                "binary": hashlib.sha256(self.binary.read_bytes()).hexdigest(),
                "backend": backend.identity(),
                "decompiler": "auto",
                "schema": EXTRACTION_SCHEMA,
                "deep": False,
            }
        )
        store = ReconstructionStore(str(self.cache))
        historical = {"historical": "no snapshot attestation"}
        store.put("extraction", old_key, historical)
        store.close()
        result, _ = self.run_pipeline(backend, max_llm_calls=0)
        self.assertTrue(result)
        self.assertNotEqual(self.manifest()["extraction_key"], old_key)
        result, _ = self.run_pipeline(backend, max_llm_calls=0, resume=True)
        self.assertTrue(result)
        self.assertEqual(backend.opens, 1)
        store = ReconstructionStore(str(self.cache))
        self.assertEqual(store.get("extraction", old_key), historical)
        store.close()

    def test_corrupt_snapshot_on_resume_preserves_completed_publication(self):
        from clawmark.reconstruction.pipeline import ReconstructionPipeline

        result, backend = self.run_pipeline(max_llm_calls=0)
        self.assertTrue(result)
        before = (self.output / "MANIFEST.json").read_bytes()
        original_manifest = ReconstructionPipeline._manifest

        def corrupt(pipeline, *args, **kwargs):
            path = pipeline.input_snapshot.path
            path.chmod(0o600)
            path.write_bytes(b"corrupt copied bytes")
            return original_manifest(pipeline, *args, **kwargs)

        with patch.object(ReconstructionPipeline, "_manifest", corrupt):
            with self.assertLogs(
                "clawmark.reconstruction.pipeline", level="ERROR"
            ) as logs:
                result, _ = self.run_pipeline(backend, max_llm_calls=0, resume=True)
        self.assertFalse(result)
        self.assertEqual((self.output / "MANIFEST.json").read_bytes(), before)
        self.assertIn("snapshot", "\n".join(logs.output))
        self.assertEqual(self.binary.read_bytes(), b"static fixture")

    def test_selective_evidence_reopens_the_same_copy_after_worker_close(self):
        paths = []

        class EvidenceFixture(FakeBackend):
            def open_binary(inner, source, deep=False):
                paths.append(Path(source))
                self.assertEqual(Path(source).read_bytes(), b"static fixture")
                return super().open_binary(source, deep)

            def close(inner):
                self.binary.write_bytes(b"changed between native sessions")

            def get_type_layouts(inner):
                return {}

            def get_function_evidence(inner, address, normalized=False):
                return {"origin": "fixture", "address": address, "calls": [], "cfg": []}

        result, backend = self.run_pipeline(
            EvidenceFixture(), evidence="selective", max_llm_calls=0
        )
        self.assertTrue(result)
        self.assertEqual(backend.opens, 2)
        self.assertEqual(paths[0], paths[1])
        self.assertFalse(paths[0].exists())

    def test_cached_fact_identity_mismatch_cannot_be_used_on_resume(self):
        result, backend = self.run_pipeline(max_llm_calls=0)
        self.assertTrue(result)
        before = (self.output / "MANIFEST.json").read_bytes()
        key = self.manifest()["extraction_key"]
        store = ReconstructionStore(str(self.cache))
        record = store.get("extraction", key)
        record["input_verification"]["binary"]["sha256"] = "0" * 64
        store.put("extraction", key, record)
        store.close()
        with self.assertLogs("clawmark.reconstruction.pipeline", level="ERROR") as logs:
            result, _ = self.run_pipeline(backend, max_llm_calls=0, resume=True)
        self.assertFalse(result)
        self.assertIn("different input identities", "\n".join(logs.output))
        self.assertEqual((self.output / "MANIFEST.json").read_bytes(), before)

    def test_incomplete_export_explains_shared_header_errors_without_model_work(self):
        with patch("builtins.print") as printed:
            completed, _ = self.run_pipeline(
                FakeBackend({"0x1000": "missing_type main(void) { return 0; }"}),
                max_llm_calls=0,
            )
        self.assertFalse(completed)
        output = "\n".join(
            str(call.args[0]) for call in printed.call_args_list if call.args
        )
        self.assertIn("Shared header errors prevent source validation", output)
        self.assertIn("include/functions.h:", output)
        self.assertIn("unknown type name", output)

    def test_header_preflight_skips_naming_and_keeps_bounded_repairs(self):
        backend = FakeBackend(
            {"0x2000": "missing_t FUN_2000(int param_1) { return 0; }"}
        )
        provider = RecordingProvider()
        result, _ = self.run_pipeline(
            backend, AIAnalyzer(model_name="fixture", provider=provider)
        )
        self.assertFalse(result)
        self.assertEqual(len(provider.calls), 2)
        self.assertTrue(
            all("#ifndef" in call["messages"][0]["content"] for call in provider.calls)
        )
        record = self.manifest()
        self.assertEqual(
            record["naming"]["skip_reason"], "shared header preflight failed"
        )
        self.assertEqual(record["validation"]["files_checked"], 0)
        self.assertEqual(record["coverage"]["parseable_functions"], 0)

    def test_header_preflight_passes_before_naming_and_source_validation(self):
        backend = FakeBackend(
            {"0x2000": "int FUN_2000(int param_1) { return param_1; }"}
        )
        provider = RecordingProvider(
            {
                "functions": [
                    {"id": "fcn.00002000", "function_name": "identity", "variables": []}
                ]
            }
        )
        events = []
        original_validate = validator.validate_project

        def checked(*args, **kwargs):
            events.append("headers" if kwargs.get("headers_only") else "sources")
            return original_validate(*args, **kwargs)

        original_chat = provider.chat

        def chat(**kwargs):
            events.append("naming")
            return original_chat(**kwargs)

        with (
            patch(
                "clawmark.reconstruction.pipeline.validator.validate_project",
                side_effect=checked,
            ),
            patch.object(provider, "chat", side_effect=chat),
        ):
            result, _ = self.run_pipeline(
                backend,
                AIAnalyzer(model_name="fixture", provider=provider),
                no_rewrite=True,
            )
        self.assertTrue(result)
        self.assertEqual(events, ["headers", "naming", "sources"])
        self.assertEqual(self.manifest()["naming"]["functions_renamed"], 1)
        self.assertEqual(self.manifest()["validation"]["files_checked"], 1)
        self.assertIn("identity(", (self.output / "include/functions.h").read_text())

    def test_typedef_and_enum_names_are_reserved_before_functions_and_suggestions(self):
        class TypedBackend(FakeBackend):
            def get_detected_types(self):
                return [
                    "typedef struct exception exception;",
                    "struct exception { int value; };",
                    "enum Status { status_value = 1 };",
                ]

            def get_functions_list(self):
                return [
                    {"name": name, "address": address, "size": len(self.codes[address])}
                    for address, name in [
                        ("0x1000", "exception"),
                        ("0x2000", "fcn.00002000"),
                    ]
                ]

        backend = TypedBackend(
            {
                "0x1000": "exception *exception(exception *this) { return this; }",
                "0x2000": "exception *FUN_2000(exception *param_1) { return exception(param_1); }",
            }
        )
        provider = RecordingProvider(
            {
                "functions": [
                    {
                        "id": "fcn.00002000",
                        "function_name": "status_value",
                        "variables": [],
                    }
                ]
            }
        )
        result, _ = self.run_pipeline(
            backend,
            AIAnalyzer(model_name="fixture", provider=provider),
            no_rewrite=True,
        )
        self.assertTrue(result, (self.output / "RECONSTRUCTION_REPORT.md").read_text())
        self.assertEqual(self.manifest()["validation"]["type_errors"], 0)
        declarations = (self.output / "include/functions.h").read_text()
        self.assertRegex(declarations, r"exception\s*\*\s*exception_2\(")
        self.assertNotIn("status_value(", declarations)
        sources = "\n".join(
            path.read_text() for path in (self.output / "src").glob("*.c")
        )
        self.assertIn("return exception_2(", sources)

    def test_packed_input_stops_before_native_analysis_or_model_work(self):
        self.binary.write_bytes(upx_pe_header())
        with self.assertLogs("clawmark.reconstruction.pipeline", level="ERROR") as logs:
            result, backend = self.run_pipeline(
                ai_factory=lambda: self.fail("packed input must not create a provider")
            )
        self.assertFalse(result)
        self.assertEqual(backend.opens, 0)
        self.assertFalse(self.output.exists())
        self.assertIn("UPX-packed PE", "\n".join(logs.output))

    def test_explicit_packed_stub_export_cannot_claim_complete_application_coverage(
        self,
    ):
        self.binary.write_bytes(upx_pe_header())
        result, backend = self.run_pipeline(allow_partial=True, max_llm_calls=0)
        self.assertTrue(result)
        coverage = self.manifest()["coverage"]
        self.assertEqual(coverage["parseable_functions"], 1)
        self.assertFalse(coverage["complete"])
        self.assertEqual(coverage["input_limitations"][0]["packer"], "UPX")
        with self.assertRaisesRegex(PackagingError, "coverage is incomplete"):
            validate_upload(str(self.output))
        with self.assertLogs("clawmark.reconstruction.pipeline", level="ERROR"):
            resumed, _ = self.run_pipeline(
                backend=backend, resume=True, max_llm_calls=0
            )
        self.assertFalse(resumed)
        self.assertEqual(backend.opens, 1)

    def test_scan_explains_why_incomplete_reconstruction_was_not_uploaded(self):
        self.output.mkdir()
        report = self.output / "RECONSTRUCTION_REPORT.md"
        report.write_text("Source declarations failed validation.\n")
        analyzer = ClawMarkAnalyzer()
        captured = io.StringIO()
        with (
            patch("clawmark.cli.zeropath_client.require_zeropath_cli"),
            patch.object(analyzer, "reconstruct_binary", return_value=False),
            patch.object(analyzer, "upload_project") as upload,
            contextlib.redirect_stdout(captured),
        ):
            result = analyzer.scan_binary(str(self.binary), str(self.output))
        self.assertFalse(result)
        upload.assert_not_called()
        self.assertIn("ZeroPath scan skipped", captured.getvalue())
        self.assertIn(str(report), captured.getvalue())

    def test_valid_output_does_not_initialize_model(self):
        def forbidden():
            self.fail("valid C must not construct a provider")

        with patch(
            "clawmark.reconstruction.pipeline.validator.validate_project",
            wraps=validator.validate_project,
        ) as validate:
            result, backend = self.run_pipeline(ai_factory=forbidden)
        self.assertEqual(
            [
                call.kwargs.get("headers_only", False)
                for call in validate.call_args_list
            ],
            [True, False],
        )
        self.assertTrue(result)
        self.assertEqual(backend.opens, 1)
        self.assertTrue(self.manifest()["coverage"]["complete"])
        self.assertEqual(self.manifest()["functions"][0]["disposition"], "parseable")

    def test_resume_skips_extraction_and_requests(self):
        provider = RecordingProvider()
        ai = AIAnalyzer(model_name="fixture", provider=provider)
        result, backend = self.run_pipeline(ai=ai)
        self.assertTrue(result)
        result, _ = self.run_pipeline(backend, ai, resume=True)
        self.assertTrue(result)
        self.assertEqual(backend.opens, 1)
        self.assertEqual(len(backend.decompilations), 1)
        self.assertEqual(provider.calls, [])
        store = ReconstructionStore(str(self.cache))
        self.assertEqual(
            store.connection.execute(
                "SELECT COUNT(*) FROM artifacts WHERE stage='metrics'"
            ).fetchone()[0],
            2,
        )
        store.close()

    def test_partial_extraction_resumes_only_missing_function(self):
        backend = FakeBackend(
            {
                "0x1000": "int main(void) { return 0; }",
                "0x2000": "int other(void) { return 1; }",
            }
        )
        backend.fail.add("0x2000")
        result, _ = self.run_pipeline(backend, no_rewrite=True)
        self.assertFalse(result)
        self.assertEqual(self.manifest()["coverage"]["unresolved_functions"], 1)
        backend.fail.clear()
        result, _ = self.run_pipeline(backend, no_rewrite=True, resume=True)
        self.assertTrue(result)
        self.assertEqual(backend.decompilations.count("0x1000"), 1)
        self.assertEqual(self.manifest()["coverage"]["emitted_functions"], 2)

    def test_native_gap_blocks_naming_and_repairs_before_provider_creation(self):
        for code, unresolved in (
            ("int FUN_2000(int param_1) { return param_1; }", 1),
            ("missing_t FUN_2000(int param_1) { return param_1; }", 2),
            ("int FUN_2000(int param_1) { return param_1 +; }", 2),
        ):
            with self.subTest(code=code):
                self.cache = self.root / f"cache-{fingerprint(code)}"
                backend = FakeBackend(
                    {"0x2000": code, "0x3000": "int FUN_3000(void) { return 0; }"}
                )
                backend.fail.add("0x3000")
                result, _ = self.run_pipeline(
                    backend,
                    force=self.output.exists(),
                    ai_factory=lambda: self.fail(
                        "incomplete native extraction must not create a provider"
                    ),
                )
                self.assertFalse(result)
                record = self.manifest()
                self.assertEqual(record["coverage"]["unresolved_functions"], unresolved)
                self.assertEqual(record["naming"].get("submitted_batches", 0), 0)
                self.assertIn("incomplete", record["naming"]["skip_reason"])

    def test_native_gap_restores_cached_names_and_resume_requests_only_missing_names(
        self,
    ):
        backend = FakeBackend(
            {
                "0x2000": "int FUN_2000(int param_1) { return param_1; }",
                "0x3000": "int FUN_3000(void) { return 1; }",
                "0x4000": "int FUN_4000(void) { return 2; }",
            }
        )
        backend.fail.add("0x4000")
        provider = RecordingProvider(
            {
                "functions": [
                    {
                        "id": "fcn.00002000",
                        "function_name": "identity",
                        "variables": [{"old_name": "param_1", "new_name": "value"}],
                    }
                ]
            }
        )
        ai = AIAnalyzer(model_name="fixture", provider=provider)
        # Existing versions could spend requests on an incomplete export;
        # an explicit partial run seeds the same per-function cache contract.
        result, _ = self.run_pipeline(backend, ai, allow_partial=True)
        self.assertTrue(result)
        self.assertEqual(len(provider.calls), 1)

        result, _ = self.run_pipeline(backend, ai, resume=True)
        self.assertFalse(result)
        self.assertEqual(len(provider.calls), 1)
        naming = self.manifest()["naming"]
        self.assertEqual(naming["cached_functions"], 1)
        self.assertEqual(naming["functions_renamed"], 1)
        self.assertEqual(naming["variables_renamed"], 1)
        self.assertEqual(naming["unprocessed_functions"], 1)
        sources = "\n".join(
            path.read_text() for path in (self.output / "src").glob("*.c")
        )
        self.assertIn("identity(int value)", sources)

        backend.fail.clear()
        provider.payload = {
            "functions": [
                {"id": "fcn.00003000", "function_name": "first", "variables": []},
                {"id": "fcn.00004000", "function_name": "second", "variables": []},
            ]
        }
        result, _ = self.run_pipeline(backend, ai, resume=True)
        self.assertTrue(result)
        self.assertEqual(backend.decompilations.count("0x2000"), 1)
        self.assertEqual(len(provider.calls), 2)
        request = json.loads(
            provider.calls[-1]["messages"][0]["content"].rsplit("\n\n", 1)[1]
        )
        self.assertEqual(
            {item["id"] for item in request["functions"]},
            {"fcn.00003000", "fcn.00004000"},
        )
        self.assertTrue(self.manifest()["coverage"]["complete"])
        self.assertEqual(self.manifest()["naming"]["cached_functions"], 1)

    def test_audited_export_upgrade_reuses_native_bodies_and_paid_names(self):
        class CompatibleBackend(FakeBackend):
            def compatible_export_identities(self, identity):
                return (
                    [{**identity, "version": "fixture-1"}]
                    if identity["version"] == "fixture-2"
                    else []
                )

        backend = CompatibleBackend(
            {
                "0x2000": "int FUN_2000(int param_1) { return param_1; }",
                "0x3000": "int FUN_3000(void) { return 1; }",
            }
        )
        backend.fail.add("0x3000")
        provider = RecordingProvider(
            {
                "functions": [
                    {"id": "fcn.00002000", "function_name": "identity", "variables": []}
                ]
            }
        )
        ai = AIAnalyzer(model_name="fixture", provider=provider)
        result, _ = self.run_pipeline(backend, ai, allow_partial=True)
        self.assertTrue(result)
        previous_key = self.manifest()["extraction_key"]

        backend.version = "fixture-2"
        backend.fail.clear()
        result, _ = self.run_pipeline(backend, ai, resume=True, max_llm_calls=0)
        self.assertTrue(result)
        self.assertNotEqual(self.manifest()["extraction_key"], previous_key)
        self.assertEqual(backend.decompilations.count("0x2000"), 1)
        self.assertEqual(backend.decompilations.count("0x3000"), 2)
        self.assertEqual(len(provider.calls), 1)
        self.assertEqual(self.manifest()["naming"]["cached_functions"], 1)
        self.assertEqual(self.manifest()["naming"]["functions_renamed"], 1)

        # Later unaudited versions must not inherit native exports just because
        # this backend once supported a compatible upgrade.
        backend.version = "fixture-3"
        result, _ = self.run_pipeline(backend, ai, resume=True, max_llm_calls=0)
        self.assertTrue(result)
        self.assertEqual(backend.decompilations.count("0x2000"), 2)

    def test_packaged_output_resumes_without_losing_repository(self):
        result, backend = self.run_pipeline(no_rewrite=True)
        self.assertTrue(result)
        package_project(str(self.output), self.binary.name)
        git_head = (self.output / ".git/HEAD").read_bytes()
        readme = (self.output / "README.md").read_bytes()
        result, _ = self.run_pipeline(backend, no_rewrite=True, resume=True)
        self.assertTrue(result)
        self.assertEqual(backend.opens, 1)
        self.assertEqual((self.output / ".git/HEAD").read_bytes(), git_head)
        self.assertEqual((self.output / "README.md").read_bytes(), readme)

    def test_repeated_uploads_leave_export_unchanged(self):
        self.run_pipeline(no_rewrite=True)
        app = ClawMarkAnalyzer()
        snapshots = []

        def scan_snapshot(project, sarif_path):
            snapshot = Path(project)
            self.assertNotEqual(snapshot, self.output)
            self.assertTrue((snapshot / ".git").is_dir())
            snapshots.append(snapshot)
            return ScanResult(sarif_path=sarif_path, stdout="")

        for previously_packaged in (False, True):
            with self.subTest(previously_packaged=previously_packaged):
                if previously_packaged:
                    package_project(str(self.output), self.binary.name)
                before = {
                    path.relative_to(self.output): path.read_bytes()
                    for path in self.output.rglob("*")
                    if path.is_file()
                }
                with (
                    patch("clawmark.zeropath.scan", side_effect=scan_snapshot),
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    for _ in range(2):
                        self.assertTrue(app.upload_project(str(self.output)))
                after = {
                    path.relative_to(self.output): path.read_bytes()
                    for path in self.output.rglob("*")
                    if path.is_file()
                }
                self.assertEqual(after, before)
        self.assertTrue(all(not path.exists() for path in snapshots))

    def test_model_change_does_not_reextract(self):
        result, backend = self.run_pipeline(no_rewrite=True)
        self.assertTrue(result)
        ai = AIAnalyzer(model_name="new-model", provider=RecordingProvider())
        result, _ = self.run_pipeline(backend, ai, resume=True)
        self.assertTrue(result)
        self.assertEqual(backend.opens, 1)

    def test_manifest_records_symbol_provenance_for_every_backend(self):
        result, backend = self.run_pipeline(no_rewrite=True)
        self.assertTrue(result)
        record = self.manifest()
        self.assertEqual(record["schema_version"], 5)
        symbols = record["symbols"]
        # A backend that cannot consume a symbol file still reports a complete
        # record, so "no symbols" is never indistinguishable from "not asked".
        self.assertEqual(symbols["status"], "unsupported_backend")
        self.assertIsNone(symbols["applied"])
        self.assertIn("symbol_sources", symbols)

    def test_an_applied_symbol_file_reextracts_and_is_reported(self):
        class SymbolFixture(FakeBackend):
            """A backend whose identity carries an applied symbol file."""

            def __init__(self):
                super().__init__()
                self.symbol_sha = None

            def identity(self):
                base = super().identity()
                if self.symbol_sha is None:
                    return base
                return {**base, "symbol_file": {"sha256": self.symbol_sha}}

            def get_symbol_provenance(self):
                return {
                    "schema_version": 1,
                    "mode": "local",
                    "status": "applied" if self.symbol_sha else "not_found",
                    "detail": "",
                    "requested": {
                        "kind": "pdb",
                        "name": "s.pdb",
                        "guid": "A",
                        "age": 1,
                    },
                    "applied": {"sha256": self.symbol_sha} if self.symbol_sha else None,
                }

        backend = SymbolFixture()
        result, _ = self.run_pipeline(backend, no_rewrite=True)
        self.assertTrue(result)
        self.assertEqual(self.manifest()["symbols"]["status"], "not_found")

        # Applying a symbol file changes identity, so extraction must repeat
        # rather than reuse decompilations produced without recovered names.
        backend.symbol_sha = "b" * 64
        result, _ = self.run_pipeline(backend, no_rewrite=True, resume=True)
        self.assertTrue(result)
        self.assertEqual(backend.opens, 2)
        applied = self.manifest()["symbols"]
        self.assertEqual(applied["status"], "applied")
        self.assertEqual(applied["applied"]["sha256"], "b" * 64)

    def test_backend_version_change_invalidates_extraction(self):
        _, backend = self.run_pipeline(no_rewrite=True)
        backend.version = "fixture-2"
        result, _ = self.run_pipeline(backend, no_rewrite=True, resume=True)
        self.assertTrue(result)
        self.assertEqual(backend.opens, 2)

    def test_deep_analysis_invalidates_only_radare_extraction(self):
        for backend_name, opens in (("ghidra", 1), ("radare2", 2)):
            with self.subTest(backend=backend_name):
                self.output = self.root / f"out-{backend_name}"
                self.cache = self.root / f"cache-{backend_name}"
                backend = FakeBackend()
                with patch.object(
                    backend, "identity", return_value={"backend": backend_name}
                ):
                    for deep, resume in (("false", False), ("true", True)):
                        with patch.dict(os.environ, RECONSTRUCTION_DEEP_ANALYSIS=deep):
                            result, _ = self.run_pipeline(
                                backend, no_rewrite=True, resume=resume
                            )
                        self.assertTrue(result)
                self.assertEqual(backend.opens, opens)
                self.assertEqual(len(backend.decompilations), opens)

    def test_manual_output_edits_are_protected(self):
        self.run_pipeline(no_rewrite=True)
        source = next((self.output / "src").glob("*.c"))
        source.write_text(source.read_text() + "\n/* manual change */\n")
        result, _ = self.run_pipeline(no_rewrite=True, resume=True)
        self.assertFalse(result)
        self.assertIn("manual change", source.read_text())

    def test_accepted_repair_is_cached_and_source_span_is_true(self):
        backend = FakeBackend(
            {"0x1000": "int main(void) {\n int x = 0;\n x += 1\n return x;\n}"}
        )
        provider = RecordingProvider(
            {"edits": [{"old": "x += 1\n", "new": "x += 1;\n"}]}
        )
        ai = AIAnalyzer(model_name="fixture", provider=provider)
        with patch(
            "clawmark.reconstruction.pipeline.validator.validate_project",
            wraps=validator.validate_project,
        ) as validate:
            result, _ = self.run_pipeline(backend, ai)
        self.assertEqual(
            [
                call.kwargs.get("headers_only", False)
                for call in validate.call_args_list
            ],
            [True, False, False],
        )
        self.assertTrue(result)
        self.assertEqual(len(provider.calls), 1)
        record = self.manifest()["functions"][0]
        self.assertTrue(record["rewritten_by_ai"])
        lines = (self.output / record["source_file"]).read_text().splitlines()
        self.assertIn("int main", lines[record["start_line"] - 1])
        self.assertEqual(lines[record["end_line"] - 1], "}")
        with patch(
            "clawmark.reconstruction.pipeline.validator.validate_project",
            wraps=validator.validate_project,
        ) as validate:
            result, _ = self.run_pipeline(backend, ai, resume=True)
        self.assertEqual(
            [
                call.kwargs.get("headers_only", False)
                for call in validate.call_args_list
            ],
            [True, False, False],
        )
        self.assertTrue(result)
        self.assertEqual(len(provider.calls), 1)

    def test_rejected_repairs_preserve_original_and_stop_after_two_rounds(self):
        code = "int main(void) {\n int x = 0;\n x += 1\n return x;\n}"
        backend = FakeBackend({"0x1000": code})
        provider = RecordingProvider(
            {"edits": [{"old": "x += 1\n", "new": "x += 2;\n"}]}
        )
        ai = AIAnalyzer(model_name="fixture", provider=provider)
        result, _ = self.run_pipeline(backend, ai)
        self.assertFalse(result)
        self.assertEqual(len(provider.calls), 2)
        self.assertIn("x += 1\n", next((self.output / "src").glob("*.c")).read_text())
        result, _ = self.run_pipeline(backend, ai, resume=True)
        self.assertFalse(result)
        self.assertEqual(len(provider.calls), 2)

    def test_zero_budget_never_constructs_provider(self):
        backend = FakeBackend({"0x1000": "int main(void) { return 0 }"})
        result, _ = self.run_pipeline(
            backend, max_llm_calls=0, ai_factory=lambda: self.fail("provider created")
        )
        self.assertFalse(result)
        self.assertFalse(self.manifest()["coverage"]["complete"])

    def test_large_function_is_not_excluded(self):
        code = "int main(void) {\n int x=0;\n" + " x += 1;\n" * 2000 + " return x;\n}"
        result, _ = self.run_pipeline(FakeBackend({"0x1000": code}), no_rewrite=True)
        self.assertTrue(result)
        self.assertEqual(self.manifest()["coverage"]["emitted_functions"], 1)

    def test_corrupt_cached_object_is_not_success(self):
        store = ReconstructionStore(str(self.cache))
        value = {"code": "valid"}
        store.put("function", "key", value)
        (self.cache / "objects" / (fingerprint(value) + ".json")).write_text(
            '{"code":"wrong"}'
        )
        self.assertIsNone(store.get("function", "key"))
        store.put("function", "key", value)
        self.assertEqual(store.get("function", "key"), value)
        store.close()

    def test_upload_validates_hashes_coverage_and_compiler(self):
        self.run_pipeline(no_rewrite=True)
        validate_upload(str(self.output))
        source = next((self.output / "src").glob("*.c"))
        source.write_text(source.read_text() + "\n/* edited */")
        with self.assertRaises(PackagingError):
            validate_upload(str(self.output))
        with contextlib.redirect_stdout(io.StringIO()):
            validate_upload(str(self.output), allow_partial=True)
        with patch("clawmark.validation.compiler.find_c_compiler", return_value=None):
            with self.assertRaises(PackagingError):
                validate_upload(str(self.output))

    def test_legacy_upload_needs_override(self):
        self.run_pipeline(no_rewrite=True)
        (self.output / "MANIFEST.json").unlink()
        with self.assertRaises(PackagingError):
            validate_upload(str(self.output))

    def test_header_error_precedes_body_repairs(self):
        backend = FakeBackend({"0x1000": "missing_t main(void) { return 0; }"})
        provider = RecordingProvider()
        result, _ = self.run_pipeline(
            backend, AIAnalyzer(model_name="fixture", provider=provider)
        )
        self.assertFalse(result)
        self.assertEqual(len(provider.calls), 2)
        self.assertTrue(
            all("#ifndef" in c["messages"][0]["content"] for c in provider.calls)
        )

    def test_layout_change_removes_obsolete_sources(self):
        self.run_pipeline(no_rewrite=True)
        result, _ = self.run_pipeline(no_rewrite=True, resume=True, single_file=True)
        self.assertTrue(result)
        self.assertEqual(
            [str(p.relative_to(self.output)) for p in self.output.rglob("*.c")],
            ["reconstructed.c"],
        )

    def test_cached_proposal_survives_interruption(self):
        backend = FakeBackend({"0x1000": "int main(void) {\n return 0\n}"})
        provider = RecordingProvider(
            {"edits": [{"old": "return 0\n", "new": "return 0;\n"}]}
        )
        ai = AIAnalyzer(model_name="fixture", provider=provider)
        with patch(
            "clawmark.reconstruction.pipeline.ReconstructionPipeline._validate_candidate",
            side_effect=KeyboardInterrupt,
        ):
            result, _ = self.run_pipeline(backend, ai)
        self.assertFalse(result)
        self.assertEqual(len(provider.calls), 1)
        result, _ = self.run_pipeline(backend, ai, resume=True)
        self.assertTrue(result)
        self.assertEqual(len(provider.calls), 1)

    def test_failed_resume_preserves_the_previous_complete_export(self):
        result, backend = self.run_pipeline(max_llm_calls=0)
        self.assertTrue(result)
        before = {
            str(path.relative_to(self.output)): path.read_bytes()
            for path in self.output.rglob("*")
            if path.is_file()
        }
        for stage, error in (
            ("_rename", KeyboardInterrupt()),
            ("_validate", RuntimeError("fixture validation failure")),
        ):
            with (
                self.subTest(stage=stage),
                patch(
                    "clawmark.reconstruction.pipeline.ReconstructionPipeline." + stage,
                    side_effect=error,
                ),
            ):
                result, _ = self.run_pipeline(backend, resume=True, max_llm_calls=0)
            self.assertFalse(result)
            after = {
                str(path.relative_to(self.output)): path.read_bytes()
                for path in self.output.rglob("*")
                if path.is_file()
            }
            self.assertEqual(after, before)
        store = ReconstructionStore(str(self.cache))
        try:
            self.assertEqual(
                store.connection.execute(
                    "SELECT COUNT(*) FROM artifacts WHERE stage='metrics'"
                ).fetchone()[0],
                3,
            )
        finally:
            store.close()
        result, _ = self.run_pipeline(backend, resume=True, max_llm_calls=0)
        self.assertTrue(result)

    def test_cancelled_native_request_does_not_schedule_remaining_functions(self):
        from clawmark.backends.errors import Cancelled

        backend = FakeBackend(
            {
                "0x1000": "int main(void) { return 0; }",
                "0x2000": "int second(void) { return 2; }",
            }
        )
        with patch.object(
            backend,
            "decompile_function",
            side_effect=Cancelled("native request cancelled"),
        ) as decompile:
            result, _ = self.run_pipeline(backend, max_llm_calls=0)
        self.assertFalse(result)
        self.assertEqual(decompile.call_count, 1)

    def test_partial_native_failure_retains_structured_category(self):
        backend = FakeBackend(
            {
                "0x1000": "int main(void) { return 0; }",
                "0x2000": "int second(void) { return 2; }",
            }
        )
        backend.fail.add("0x2000")
        result, _ = self.run_pipeline(backend, max_llm_calls=0)
        self.assertFalse(result)
        omission = next(
            item
            for item in self.manifest()["skipped_functions"]
            if item["address"] == "0x2000"
        )
        self.assertEqual(omission["failure"]["category"], "resource_limit")

    def test_header_repair_is_cached_before_body_repairs(self):
        backend = FakeBackend({"0x1000": "missing_t main(void) { return 0; }"})
        provider = RecordingProvider(
            {
                "edits": [
                    {
                        "old": '#include "types.h"',
                        "new": '#include "types.h"\ntypedef int missing_t;',
                    }
                ]
            }
        )
        ai = AIAnalyzer(model_name="fixture", provider=provider)
        result, _ = self.run_pipeline(backend, ai)
        self.assertTrue(result)
        result, _ = self.run_pipeline(backend, ai, resume=True)
        self.assertTrue(result)
        self.assertEqual(len(provider.calls), 1)

    def test_oversized_failure_does_not_block_smaller_repair(self):
        codes = {
            "0x1000": "int main(void) {\n" + " /* huge */\n" * 6000 + " return 0\n}",
            "0x2000": "int other(void) {\n return 0\n}",
        }
        provider = RecordingProvider(
            {"edits": [{"old": "return 0\n", "new": "return 0;\n"}]}
        )
        result, _ = self.run_pipeline(
            FakeBackend(codes),
            AIAnalyzer(model_name="fixture", provider=provider),
            no_rename=True,
        )
        self.assertFalse(result)
        self.assertEqual(len(provider.calls), 1)
        self.assertEqual(self.manifest()["coverage"]["parseable_functions"], 1)

    def test_model_change_invalidates_repair_without_reextracting(self):
        backend = FakeBackend({"0x1000": "int main(void) {\n return 0\n}"})
        provider = RecordingProvider(
            {"edits": [{"old": "return 0\n", "new": "return 0;\n"}]}
        )
        result, _ = self.run_pipeline(
            backend, AIAnalyzer(model_name="one", provider=provider)
        )
        self.assertTrue(result)
        result, _ = self.run_pipeline(
            backend, AIAnalyzer(model_name="two", provider=provider), resume=True
        )
        self.assertTrue(result)
        self.assertEqual(len(provider.calls), 2)
        self.assertEqual(backend.opens, 1)

    def test_rejected_request_does_not_block_other_repairs(self):
        class Rejected(ValueError):
            def __init__(self, status):
                super().__init__("request does not fit the model")
                self.status_code = status

        class RejectMain(RecordingProvider):
            def chat(self, **kwargs):
                response = super().chat(**kwargs)
                source = kwargs["messages"][0]["content"].split("Complete source:")[-1]
                if "int main(void)" in source:
                    raise Rejected(status)
                return response

        for status in (400, 422):
            with self.subTest(status=status):
                self.output = self.root / f"out-{status}"
                self.cache = self.root / f"cache-{status}"
                backend = FakeBackend(
                    {
                        "0x1000": "int main(void) {\n return 0\n}",
                        "0x2000": "int other(void) {\n return 0\n}",
                    }
                )
                provider = RejectMain(
                    {"edits": [{"old": "return 0\n", "new": "return 0;\n"}]}
                )
                ai = AIAnalyzer(model_name="fixture", provider=provider)
                ai.max_retries = 1
                result, _ = self.run_pipeline(backend, ai, no_rename=True)
                self.assertFalse(result)
                self.assertEqual(len(provider.calls), 2)
                self.assertEqual(self.manifest()["coverage"]["parseable_functions"], 1)
                self.assertTrue(ai.ledger.can_schedule)

    def test_provider_outage_does_not_permanently_consume_repair_rounds(self):
        class Broken:
            def chat(self, **kwargs):
                raise ConnectionError("offline")

        backend = FakeBackend({"0x1000": "int main(void) {\n return 0\n}"})
        ai = AIAnalyzer(model_name="fixture", provider=Broken())
        with patch("clawmark.llm.analyzer.time.sleep"):
            for resume in (False, True):
                result, _ = self.run_pipeline(backend, ai, resume=resume)
                self.assertFalse(result)
        provider = RecordingProvider(
            {"edits": [{"old": "return 0\n", "new": "return 0;\n"}]}
        )
        ai.provider = provider
        result, _ = self.run_pipeline(backend, ai, resume=True)
        self.assertTrue(result)
        self.assertEqual(len(provider.calls), 1)

    def test_provider_failures_are_reported_without_leaking_exception_payloads(self):
        class Broken:
            def chat(self, **kwargs):
                raise RuntimeError("upstream payload with secret-token-123")

        backend = FakeBackend(
            {
                hex(0x1000 + index * 0x100): f"int f{index}(void) {{\n return 0\n}}"
                for index in range(3)
            }
        )
        with (
            patch("clawmark.llm.analyzer.time.sleep"),
            patch("builtins.print") as printed,
        ):
            result, _ = self.run_pipeline(
                backend, AIAnalyzer(model_name="fixture", provider=Broken())
            )
        self.assertFalse(result)
        console = "\n".join(
            str(call.args[0]) for call in printed.call_args_list if call.args
        )
        report = (self.output / "RECONSTRUCTION_REPORT.md").read_text()
        for output in (console, report):
            self.assertIn("Provider requests failed: 9 (RuntimeError)", output)
            self.assertIn("Three consecutive jobs exhausted transient retries", output)
            self.assertNotIn("secret-token-123", output)

    def test_interrupted_publishing_accepts_only_recorded_hashes(self):
        self.output.mkdir()
        (self.output / "old.c").write_text("old")
        draft = self.root / "draft"
        draft.mkdir()
        (draft / "new.c").write_text("new")
        store = ReconstructionStore(str(self.cache))
        replace = os.replace

        def interrupt_export(source, target):
            if Path(target).parent == self.output:
                raise KeyboardInterrupt
            return replace(source, target)

        with patch(
            "clawmark.reconstruction.store.os.replace", side_effect=interrupt_export
        ):
            with self.assertRaises(KeyboardInterrupt):
                publish_output(store, "key", "hash", str(draft), str(self.output))
        journal = store.get("output", "key")
        verify_output(
            str(self.output), journal["inventory"], journal["previous_inventory"]
        )
        (self.output / "old.c").write_text("manual edit")
        with self.assertRaises(ValueError):
            verify_output(
                str(self.output), journal["inventory"], journal["previous_inventory"]
            )
        store.close()

    def test_void_definition_wins_over_backend_signature(self):
        backend = FakeBackend({"0x1000": "void main(void) {}"})
        backend.get_function_signature = lambda address: "int main(int value);"
        result, _ = self.run_pipeline(backend, no_rewrite=True)
        self.assertTrue(result)
        self.assertIn(
            "void main(void);", (self.output / "include/functions.h").read_text()
        )

    def test_native_type_aliases_and_forward_declarations_are_retained(self):
        backend = FakeBackend({"0x1000": "node_t *main(void) { return 0; }"})
        backend.get_detected_types = lambda: [
            "typedef struct node node_t;",
            "typedef int (*compare_fn)(const void *, const void *);",
            "struct node { compare_fn compare; node_t *next; };",
        ]
        result, _ = self.run_pipeline(backend, no_rewrite=True)
        self.assertTrue(result)
        types = (self.output / "include/types.h").read_text()
        self.assertIn("typedef struct node node_t;", types)
        self.assertIn("(*compare_fn)", types)
        self.assertIn("node_t *next;", types)

    def test_compiler_echoed_source_is_not_a_fatal_diagnostic(self):
        from types import SimpleNamespace
        from clawmark.validation import compiler as validator

        self.output.mkdir()
        (self.output / "main.c").write_text(
            'int main(void) { puts("Fatal error:"); return 0; }'
        )
        compiler = SimpleNamespace(
            returncode=1,
            stderr=(
                "main.c:1:1: error: implicit declaration of function 'puts'\n"
                '  1 | int main(void) { puts("Fatal error:"); return 0; }\n'
                "    |                  ^\n"
            ),
            stdout="",
        )
        with (
            patch(
                "clawmark.validation.compiler.find_c_compiler", return_value="/fake/gcc"
            ),
            patch("clawmark.validation.compiler.subprocess.run", return_value=compiler),
        ):
            report = validator.validate_project(str(self.output))
        self.assertTrue(report.is_parseable)
        self.assertEqual(len(report.type_errors), 1)


class RequestTests(unittest.TestCase):
    def test_full_rewrite_input_and_oversized_rejection(self):
        code = (
            "int sample(void) {\n"
            + " /* padding */\n" * 300
            + " tail_call(); return 0; }"
        )
        provider = RecordingProvider(
            {
                "code": code,
                "signature": "int sample(void)",
                "defines": [],
                "structs": [],
            }
        )
        ai = AIAnalyzer(model_name="fixture", provider=provider)
        self.assertIsNotNone(ai.rewrite_function(code, "sample"))
        self.assertIn("tail_call", provider.calls[0]["messages"][0]["content"])
        ai.prompt_limits = PromptLimits(request_bytes=100)
        self.assertIsNone(ai.rewrite_function(code, "sample"))
        self.assertEqual(len(provider.calls), 1)

    def test_type_samples_continue_and_empty_input_costs_nothing(self):
        provider = RecordingProvider({"types": []})
        ai = AIAnalyzer(model_name="fixture", provider=provider)
        ai.infer_types(["x" * 100000, "int smaller(void) { return 1; }"])
        self.assertIn("smaller", provider.calls[0]["messages"][0]["content"])
        ai.infer_types(["x" * 100000])
        self.assertEqual(len(provider.calls), 1)

    def test_context_is_bounded_in_bytes(self):
        context = Reconstructor._build_context(
            {}, [], [], [{"string": "界" * 100000}], []
        )
        self.assertLessEqual(len(context.encode()), 8000)

    def test_atomic_attempt_limit_under_concurrency(self):
        ledger = RequestLedger(7)

        def attempt(_):
            try:
                return ledger.reserve()
            except BudgetExhausted:
                return None

        with ThreadPoolExecutor(max_workers=8) as executor:
            values = list(executor.map(attempt, range(100)))
        self.assertEqual(sum(value is not None for value in values), 7)
        self.assertEqual(ledger.snapshot()["attempts"], 7)

    def test_retry_attempts_share_budget(self):
        class Broken:
            def chat(self, **kwargs):
                raise ConnectionError("offline")

        ai = AIAnalyzer(
            model_name="fixture", provider=Broken(), ledger=RequestLedger(2)
        )
        with patch("clawmark.llm.analyzer.time.sleep"):
            with self.assertRaises(BudgetExhausted):
                ai._call_api(
                    messages=[{"role": "user", "content": "x"}], model="fixture"
                )
        self.assertEqual(ai.ledger.snapshot()["attempts"], 2)
        self.assertIsNone(ai.ledger.snapshot()["usage"]["input_tokens"])

    def test_interrupted_request_usage_stays_unknown(self):
        ledger = RequestLedger(2)
        first = ledger.reserve()
        ledger.record(
            first,
            "repair",
            0.1,
            Completion("{}", input_tokens=10, output_tokens=3, cost_usd=0.01),
        )
        ledger.reserve()  # provider was interrupted before a response was recorded
        metrics = ledger.snapshot()
        self.assertEqual(metrics["unfinished_attempts"], 1)
        self.assertIsNone(metrics["usage"]["cost_usd"])
        self.assertEqual(metrics["usage"]["cost_usd_reported"], 0.01)
        self.assertFalse(metrics["usage"]["cost_usd_complete"])

    def test_incomplete_provider_output_is_rejected(self):
        class Incomplete:
            def chat(self, **kwargs):
                return Completion("{}", finish_reason="length")

        ai = AIAnalyzer(model_name="fixture", provider=Incomplete())
        with self.assertRaises(ValueError):
            ai._call_api(messages=[{"role": "user", "content": "x"}], model="fixture")
        self.assertEqual(ai.ledger.snapshot()["attempts"], 1)

    def test_anchored_edits_and_operation_guard(self):
        original = "int f(int x) { dangerous(x); return x < 10; }"
        self.assertIsNone(apply_anchored_edits(original, [{"old": "x", "new": "y"}]))
        self.assertFalse(
            preserves_operations(original, original.replace("dangerous(x);", ""))
        )
        self.assertFalse(
            preserves_operations(original, original.replace("< 10", "<= 10"))
        )
        self.assertFalse(
            preserves_operations(original, original.replace("int f", "long f"))
        )
        self.assertTrue(
            preserves_operations(
                original, original.replace("return", "/* comment */ return")
            )
        )
        self.assertFalse(
            preserves_operations(
                original, original.replace("dangerous(x)", "dangerous(y)")
            )
        )
        pointer = "int f(int *p, int *q, int x) { p[x] = x; return 0; }"
        self.assertFalse(preserves_operations(pointer, pointer.replace("p[x]", "q[x]")))
        conditional = "int f(int x) { if (x) dangerous(x); return 0; }"
        self.assertFalse(
            preserves_operations(conditional, conditional.replace("if (x)", "if (x);"))
        )
        self.assertFalse(
            preserves_operations("extern int x;", "extern int x = 9;", header=True)
        )

    def test_permanent_errors_stop_future_requests(self):
        class Unauthorized(Exception):
            def __init__(self):
                self.status_code = 401

        class Broken:
            def chat(self, **kwargs):
                raise Unauthorized()

        ai = AIAnalyzer(
            model_name="fixture", provider=Broken(), ledger=RequestLedger(100)
        )
        with self.assertRaises(ProviderRequestFailed) as caught:
            ai._call_api(messages=[], model="fixture")
        self.assertIsInstance(caught.exception.__cause__, Unauthorized)
        self.assertEqual(ai.ledger.snapshot()["attempts"], 1)
        self.assertFalse(ai.ledger.can_schedule)

    def test_provider_failure_preserves_cause_without_mutating_it(self):
        error = ConnectionError("offline")

        class Broken:
            def chat(self, **kwargs):
                raise error

        ai = AIAnalyzer(model_name="fixture", provider=Broken())
        ai.max_retries = 1
        with self.assertRaises(ProviderRequestFailed) as caught:
            ai._call_api(messages=[], model="fixture")
        self.assertIs(caught.exception.__cause__, error)
        self.assertEqual(vars(error), {})

    def test_transient_circuit_and_unknown_usage(self):
        class Broken:
            def chat(self, **kwargs):
                raise ConnectionError("offline")

        ai = AIAnalyzer(
            model_name="fixture", provider=Broken(), ledger=RequestLedger(100)
        )
        with patch("clawmark.llm.analyzer.time.sleep"):
            for _ in range(3):
                with self.assertRaises(ProviderRequestFailed) as caught:
                    ai._call_api(messages=[], model="fixture")
                self.assertIsInstance(caught.exception.__cause__, ConnectionError)
        self.assertFalse(ai.ledger.can_schedule)
        self.assertEqual(ai.ledger.snapshot()["attempts"], 3 * ai.max_retries)
        ledger = RequestLedger(2)
        ledger.record(ledger.reserve(), "test", 0, error="ConnectionError")
        ledger.record(ledger.reserve(), "test", 0, Completion("", input_tokens=10))
        self.assertIsNone(ledger.snapshot()["usage"]["input_tokens"])
        self.assertEqual(ledger.snapshot()["usage"]["input_tokens_reported"], 10)

    def test_codex_usage_is_retained_with_the_final_answer(self):
        from types import SimpleNamespace

        captured = []

        def run(provider, argv, prompt):
            captured.extend(argv)
            Path(argv[argv.index("--output-last-message") + 1]).write_text(
                '{"edits": []}'
            )
            return SimpleNamespace(
                stdout='{"type":"turn.completed","usage":{"input_tokens":100,"cached_input_tokens":80,"output_tokens":12}}\n'
            )

        with (
            patch("clawmark.llm.provider.shutil.which", return_value="/fake/codex"),
            patch.object(LocalCliProvider, "_run", run),
        ):
            provider = CodexProvider()
            try:
                result = provider.chat(
                    [{"role": "user", "content": "fixture"}], "configured-model"
                )
            finally:
                provider._workspace.cleanup()
        self.assertIn("--json", captured)
        self.assertEqual(json.loads(result), {"edits": []})
        self.assertEqual(result.input_tokens, 100)
        self.assertEqual(result.cached_input_tokens, 80)
        self.assertEqual(result.output_tokens, 12)
        self.assertIsNone(result.cost_usd)
        self.assertIsNone(CodexProvider._reported_usage("unreported")["input_tokens"])

    def test_cli_configuration_error_stops_after_one_attempt(self):
        from types import SimpleNamespace
        from clawmark.llm.runtime import PermanentProviderError

        response = SimpleNamespace(
            stdout=json.dumps(
                {
                    "is_error": True,
                    "result": "The model 'configured-model' does not exist",
                }
            )
        )
        with (
            patch("clawmark.llm.provider.shutil.which", return_value="/fake/claude"),
            patch.object(LocalCliProvider, "_run", return_value=response) as run,
        ):
            provider = ClaudeCodeProvider()
            try:
                ai = AIAnalyzer(
                    model_name="configured-model",
                    provider=provider,
                    ledger=RequestLedger(100),
                )
                with self.assertRaises(ProviderRequestFailed) as caught:
                    ai._call_api(messages=[], model=ai.model_name)
                self.assertIsInstance(
                    caught.exception.__cause__, PermanentProviderError
                )
                self.assertEqual(run.call_count, 1)
                self.assertFalse(ai.ledger.can_schedule)
            finally:
                provider._workspace.cleanup()

    def test_ten_thousand_functions_have_bounded_groups(self):
        data = {
            f"f_{n}": {
                "address": hex(n + 4096),
                "code": f"int f_{n}(void) {{ return 0; }}",
            }
            for n in range(10000)
        }
        graph = {"f_0": list(data)[1:]}
        groups = ProjectWriter("unused", {}).compute_groups(data, graph, RenameMap())
        self.assertEqual(sum(map(len, groups.values())), 10000)
        self.assertTrue(all(len(group) <= 100 for group in groups.values()))

    def test_rename_cache_invalidates_on_changes(self):
        names = RenameMap()
        names.add_function_rename("fcn.1000", "first")
        self.assertIn("first", names.apply_function_renames("fcn.1000();"))
        cached = names._function_cache
        names.apply_function_renames("fcn.1000();")
        self.assertIs(cached, names._function_cache)
        names.add_function_rename("fcn.1000", "second")
        self.assertIn("second", names.apply_function_renames("fcn.1000();"))

    def test_rename_lookup_preserves_boundaries_and_versioned_symbols(self):
        names = RenameMap()
        names.add_function_rename("sym.handle", "handle_input")
        names.add_function_rename("sym.handle@VER_1", "handle_v1")
        code = 'sym.handle@VER_1(x); sym.handle(x); obj.handle(x); "sym.handle(x)"; /* sym.handle */'
        self.assertEqual(
            names.apply_function_renames(code),
            'handle_v1(x); handle_input(x); obj.handle(x); "sym.handle(x)"; /* sym.handle */',
        )


if __name__ == "__main__":
    unittest.main()
