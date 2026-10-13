"""Serialized JSON worker adapter; the JVM lives outside the ClawMark process."""

from contextlib import ExitStack, contextmanager
from importlib.metadata import PackageNotFoundError, version
import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import time
from typing import Dict, Iterator, List, Optional

from clawmark.backends.symbol_files import (
    SymbolOptions,
    SymbolResolution,
    describe_symbols,
    identity_fields,
    prepared_symbols,
    symbol_provenance,
)
from clawmark.inputs import INPUT_POLICY, InputSnapshot, input_snapshot
from clawmark.reconstruction.store import file_hash, fingerprint
from clawmark.backends.errors import (
    BackendError,
    InvalidSettings,
    MissingTool,
    ResourceLimit,
    UnsupportedOperation,
    remote_error,
)
from clawmark.backends.settings import analysis_options, integer_setting


GHIDRA_VERSION = "12.1.3"
PYGHIDRA_VERSION = "3.1.0"
WORKER_SCHEMA = 1

# Exact source pairs whose only export change is retrying previously failed
# decompilations. Any later worker/helper change stops compatibility reuse
# until its successful primary exports have been audited again.
RECOVERY_EXPORT_COMPATIBILITY = {
    (worker, recovery): previous
    # Both checkout line endings represent the same audited source change.
    for worker, previous in (
        (
            "2e3c264361f71571c57ab3f7268541c0ceb193454a4e2174e484b6029ab59f49",
            "35797a325ce72c8be4b67f13a3bbf3e74c97f04f7c8d5b3ca8c9377eca4d7abe",
        ),
        (
            "409b99d33627b4810d0c0126ac8eda7167e0df56c1450904875749810f29702a",
            "638ac568a29d6e4f31c0c4e29df03b115111607ab9e4f3f98acf7f80a076977e",
        ),
    )
    for recovery in (
        "70e9db31e81526b50252c9c2b7d32b272453974ebea1b3e7f391f3a675911481",
        "308f8c6a5a107ccbb018d57c353a3876848935810b6c59d86cf79730eac6bcdc",
    )
}

# Keys excluded here affect only fact export, so changing one reuses the
# analyzed native project. Anything that affects native analysis must stay out
# of this tuple, which is why new keys invalidate by default.
PROJECT_IDENTITY_EXCLUSIONS = (
    "worker_sha256",
    "decompile_timeout",
    "evidence_schema",
    "evidence_sha256",
    "symbol_parser_sha256",
    "type_export_schema",
    "decompile_recovery_sha256",
)


class GhidraBackend:
    """Persistent native project per binary/settings; one worker owns its JVM."""

    def __init__(
        self,
        cache_dir: str = ".clawmark-cache",
        install_dir: Optional[str] = None,
        *,
        symbols: Optional[SymbolResolution] = None,
        symbol_options: Optional[SymbolOptions] = None,
    ):
        self.cache_dir = Path(cache_dir).resolve()
        configured = install_dir or os.getenv("GHIDRA_INSTALL_DIR")
        self.install_dir = Path(configured).resolve() if configured else None
        self.timeout = integer_setting("GHIDRA_ANALYSIS_TIMEOUT", 300)
        self.decompile_timeout = integer_setting("GHIDRA_DECOMPILE_TIMEOUT", 60)
        configured = analysis_options("GHIDRA_ANALYSIS_OPTIONS")
        # Commit native callee parameter recovery before exporting callers.
        # Otherwise each independent decompile can omit arguments that the
        # callee's own body needs. Explicit user settings still take priority.
        self.options = {"Decompiler Parameter ID": True, **configured}
        # The applied symbol file is an analysis input, but its absolute path is
        # machine-specific, so it travels in the open request while identity
        # carries the file's content hash instead.
        if symbols is not None and symbol_options is not None:
            raise ValueError("Pass symbol settings or a resolution, not both")
        self.symbols = symbols
        self._supplied_symbols = symbols
        self.symbol_options = symbol_options or SymbolOptions()
        self._prepared_input: Optional[InputSnapshot] = None
        self._owned_inputs: Optional[ExitStack] = None
        self.process: Optional[subprocess.Popen] = None
        self.log = None
        self.facts: Dict = {}
        self.decompiled: Dict[str, Dict] = {}
        self.sequence = 0
        self.buffer = b""
        self.project_dir: Optional[Path] = None
        # A supervised diagnostic child can share its process group with its
        # worker, allowing its owner to reap every descendant on forced cleanup.
        self.worker_owns_process_group = True

    def identity(self) -> Dict:
        if self.install_dir is None:
            raise InvalidSettings(
                "Set GHIDRA_INSTALL_DIR to Ghidra 12.1.3 PUBLIC; see docs/guides/GHIDRA.md"
            )
        properties = self.install_dir / "Ghidra/application.properties"
        if not properties.is_file():
            raise InvalidSettings(
                "GHIDRA_INSTALL_DIR is not a Ghidra installation; see docs/guides/GHIDRA.md"
            )
        fields = dict(
            line.split("=", 1)
            for line in properties.read_text(encoding="utf-8").splitlines()
            if "=" in line and not line.startswith("#")
        )
        try:
            binding_version = version("pyghidra")
        except PackageNotFoundError as error:
            raise MissingTool(
                "Install ClawMark and its Ghidra dependencies with pip install -e ."
            ) from error
        if (
            fields.get("application.version") != GHIDRA_VERSION
            or binding_version != PYGHIDRA_VERSION
        ):
            raise InvalidSettings(
                f"Supported pair is Ghidra {GHIDRA_VERSION} + PyGhidra {PYGHIDRA_VERSION}; see docs/guides/GHIDRA.md"
            )
        return {
            "backend": "ghidra",
            "version": GHIDRA_VERSION,
            "pyghidra": binding_version,
            "revision": fields.get("application.revision.ghidra"),
            "worker_schema": WORKER_SCHEMA,
            "input_policy": INPUT_POLICY,
            # Import settings affect native analysis, so they must invalidate
            # the project as well as exported facts from earlier imports.
            "elf_image_base_policy": "linked-zero-base-v1",
            # Native signature changes affect callers during decompilation and
            # belong in the analyzed project identity, not just the export.
            "recovery_sha256": file_hash(
                str(Path(__file__).with_name("ghidra_recovery.py"))
            ),
            "evidence_schema": 6,
            "type_export_schema": 4,
            "evidence_sha256": file_hash(
                str(Path(__file__).with_name("ghidra_evidence.py"))
            ),
            # The evidence exporter uses this parser for complete source-call
            # spans. Refresh facts after a parser fix, retaining native analysis.
            "symbol_parser_sha256": file_hash(
                str(Path(__file__).parent.parent / "reconstruction" / "symbols.py")
            ),
            "worker_sha256": file_hash(
                str(Path(__file__).with_name("ghidra_worker.py"))
            ),
            "decompile_recovery_sha256": file_hash(
                str(Path(__file__).with_name("ghidra_decompile.py"))
            ),
            "analysis_options": self.options,
            "analysis_timeout": self.timeout,
            "decompile_timeout": self.decompile_timeout,
            # Recovered names change every exported fact, so an applied symbol
            # file invalidates the native project as well as the export. The
            # key is absent when none is applied, keeping the identity of runs
            # that predate this feature unchanged.
            **identity_fields(self.symbols),
        }

    def compatible_export_identities(self, identity: Dict) -> List[Dict]:
        # No historical exporter can attest verified import. Audited exports
        # may only be reused inside the current input-policy namespace.
        if identity.get("input_policy") != INPUT_POLICY:
            return []
        previous = RECOVERY_EXPORT_COMPATIBILITY.get(
            (identity["worker_sha256"], identity["decompile_recovery_sha256"])
        )
        if previous is None:
            return []
        # Keep every analysis, ABI, evidence, symbol, and timeout field exact.
        # Only the audited retry implementation differs from the old export.
        compatible = {
            key: value
            for key, value in identity.items()
            if key != "decompile_recovery_sha256"
        }
        compatible["worker_sha256"] = previous
        return [compatible]

    def get_symbol_provenance(self) -> Dict:
        """Report the symbol-file policy and what it resolved to."""
        return symbol_provenance(self.symbols)

    @contextmanager
    def prepare_input(self, snapshot: InputSnapshot) -> Iterator[None]:
        """Borrow pipeline inputs across worker closes and evidence reopenings."""
        if self._prepared_input is not None:
            raise RuntimeError("Ghidra inputs are already prepared")
        with prepared_symbols(
            snapshot,
            cache_dir=self.cache_dir,
            options=self.symbol_options,
            supplied=self._supplied_symbols,
        ) as resolution:
            self._prepared_input = snapshot
            self.symbols = resolution
            print(describe_symbols(resolution))
            try:
                yield
            finally:
                try:
                    self._close_worker()
                finally:
                    self._prepared_input = None
                    self.symbols = self._supplied_symbols

    def verify_inputs(self) -> None:
        if self._prepared_input is None:
            raise RuntimeError("Ghidra has no prepared input")
        self._prepared_input.verify()
        applied = self.symbols.symbol_file
        if applied is not None:
            if applied.snapshot is None:
                raise ValueError("Ghidra symbol input has no verified snapshot")
            applied.snapshot.verify()

    def _input_verification(self) -> Dict:
        applied = self.symbols.symbol_file
        return {
            "binary": self._prepared_input.verification_record(),
            "symbol_file": applied.snapshot.verification_record() if applied else None,
        }

    @contextmanager
    def deadline(self, seconds: int = 60):
        # Each request has its own enforced parent deadline and native monitor.
        # A JVM call must never be interrupted by the radare2 SIGALRM mechanism.
        yield

    def open_binary(self, file_path: str, deep: bool = False) -> bool:
        """Open with configured Ghidra options; deep only applies to radare2."""
        self.close()
        try:
            if self._prepared_input is None:
                resources = ExitStack()
                self._owned_inputs = resources
                snapshot = resources.enter_context(input_snapshot(Path(file_path)))
                resources.enter_context(self.prepare_input(snapshot))
            snapshot = self._prepared_input
            if Path(file_path).resolve() not in (snapshot.path, snapshot.original_path):
                raise ValueError("Prepared input belongs to a different binary")
            self.verify_inputs()
            return self._open_snapshot(snapshot)
        except BaseException:
            self.close()
            raise

    def _open_snapshot(self, snapshot: InputSnapshot) -> bool:
        applied = self.symbols.symbol_file if self.symbols else None
        identity = self.identity()
        # Exporter changes invalidate extracted facts without repeating native
        # analysis of an unchanged program and analysis configuration.
        project_identity = {
            key: value
            for key, value in identity.items()
            if key not in PROJECT_IDENTITY_EXCLUSIONS
        }
        # input_policy requires one fresh analysis; the radare2-only deep flag
        # still cannot change a Ghidra project identity.
        key = fingerprint([snapshot.sha256, project_identity, False])
        self.project_dir = self.cache_dir / "ghidra" / key
        self.project_dir.mkdir(parents=True, exist_ok=True)
        self.log = (self.project_dir / "worker.log").open("a", encoding="utf-8")
        self.process = subprocess.Popen(
            [sys.executable, "-u", "-m", "clawmark.backends.ghidra_worker"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self.log,
            start_new_session=self.worker_owns_process_group,
        )
        os.set_blocking(self.process.stdout.fileno(), False)
        self.buffer = b""
        self.decompiled = {}
        self.facts = self._rpc(
            "open",
            timeout=self.timeout + 60,
            source=str(snapshot.path),
            input_verification=self._input_verification(),
            install_dir=str(self.install_dir),
            project_dir=str(self.project_dir),
            analysis_timeout=self.timeout,
            options=self.options,
            symbol_file=str(applied.path) if applied is not None else None,
        )
        if not isinstance(self.facts, dict) or not self.facts.get("functions"):
            raise BackendError("Ghidra returned no usable functions")
        if self.facts.get("input_verification") != self._input_verification():
            raise ValueError("Ghidra returned facts for different input identities")
        self.verify_inputs()
        return True

    def _rpc(self, operation: str, timeout: Optional[int] = None, **payload):
        if self.process is None or self.process.poll() is not None:
            raise BackendError(
                f"Ghidra worker is unavailable; see {self.project_dir}/worker.log"
            )
        self.sequence += 1
        request = {"id": self.sequence, "operation": operation, **payload}
        self.process.stdin.write((json.dumps(request) + "\n").encode("utf-8"))
        self.process.stdin.flush()
        expires = time.monotonic() + (timeout or self.decompile_timeout + 10)
        with selectors.DefaultSelector() as selector:
            selector.register(self.process.stdout, selectors.EVENT_READ)
            while b"\n" not in self.buffer:
                remaining = expires - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    self._terminate()
                    raise ResourceLimit(
                        f"Ghidra {operation} exceeded its deadline; completed artifacts remain cached"
                    )
                data = os.read(self.process.stdout.fileno(), 65536)
                if not data:
                    raise BackendError(
                        f"Ghidra worker exited during {operation}; see {self.project_dir}/worker.log"
                    )
                self.buffer += data
                if len(self.buffer) > 128 * 1024 * 1024:
                    self._terminate()
                    raise ResourceLimit(
                        "Ghidra response exceeded the 128 MiB protocol limit"
                    )
        line, self.buffer = self.buffer.split(b"\n", 1)
        try:
            response = json.loads(line)
        except (ValueError, UnicodeError) as error:
            self._terminate()
            raise BackendError("Ghidra worker returned malformed JSON") from error
        if not isinstance(response, dict) or not (
            "result" in response or "error" in response
        ):
            self._terminate()
            raise BackendError("Ghidra worker returned an invalid response")
        if response.get("id") != self.sequence:
            self._terminate()
            raise BackendError("Ghidra worker protocol lost synchronization")
        if "error" in response:
            raise remote_error(response, f"Ghidra {operation}: ")
        return response["result"]

    def get_binary_info(self, file_path: str) -> Dict:
        return self.facts["binary_info"]

    def get_backend_metrics(self) -> Dict:
        return dict(self.facts.get("native_metrics", {}))

    def get_functions_list(self) -> List[Dict]:
        return self.facts["functions"]

    def get_imports(self) -> List[Dict]:
        return self.facts["imports"]

    def get_exports(self) -> List[Dict]:
        return self.facts["exports"]

    def get_strings(self) -> List[Dict]:
        return self.facts["strings"]

    def get_string_flag_map(self) -> Dict[str, str]:
        return self.facts["str_map"]

    def get_detected_types(self) -> List[str]:
        return self.facts["types"]

    def get_call_graph(self, functions: List[Dict]) -> Dict[str, List[str]]:
        return self.facts["call_graph"]

    def get_data_symbols(self) -> List[Dict]:
        return self.facts["data_symbols"]

    def get_sections(self) -> List[Dict]:
        return self.facts["sections"]

    def read_bytes_at(self, address: str, size: int) -> str:
        if not 0 < size <= 65536:
            raise ValueError("Data-object read must be between 1 and 65536 bytes")
        return self._rpc("read_bytes", address=hex(int(address, 0)), size=size)

    def decompile_function(
        self, function_address: str, decompiler: str = "auto"
    ) -> str:
        if decompiler != "auto":
            raise UnsupportedOperation(
                "Ghidra does not accept radare2 decompiler commands"
            )
        address = hex(int(function_address, 0))
        result = self._rpc("decompile", address=address, seconds=self.decompile_timeout)
        if not isinstance(result, dict) or not isinstance(result.get("code"), str):
            raise ValueError("Malformed Ghidra decompilation")
        self.decompiled[address] = result
        return result["code"]

    def get_function_signature(self, function_address: str) -> str:
        return self.decompiled.get(hex(int(function_address, 0)), {}).get(
            "signature", ""
        )

    def get_type_layouts(self) -> Dict:
        return self.facts["layouts"]

    def get_function_evidence(self, address: str, *, normalized: bool = False) -> Dict:
        address = hex(int(address, 0))
        if normalized:
            return self._rpc(
                "decompile",
                address=address,
                seconds=self.decompile_timeout,
                normalized=True,
            )["evidence"]
        return self.decompiled[address]["evidence"]

    @property
    def active_decompiler(self) -> str:
        return "ghidra"

    def is_alive(self) -> bool:
        return self.process is not None and self.process.poll() is None

    def _terminate(self):
        if self.process is not None and self.process.poll() is None:
            # Terminate only this worker's session, including its native
            # decompiler child, never an unrelated Ghidra instance.
            if self.worker_owns_process_group:
                os.killpg(self.process.pid, signal.SIGKILL)
            else:
                self.process.kill()
            self.process.wait(timeout=10)

    def _close_worker(self) -> None:
        if self.process is not None:
            try:
                if self.process.poll() is None:
                    self._rpc("close", timeout=10)
                    self.process.wait(timeout=10)
            except (OSError, RuntimeError, TimeoutError, subprocess.TimeoutExpired):
                self._terminate()
            finally:
                self.process.stdin.close()
                self.process.stdout.close()
                self.process = None
        if self.log is not None:
            self.log.close()
            self.log = None

    def close(self) -> None:
        try:
            self._close_worker()
        finally:
            if self._owned_inputs is not None:
                resources, self._owned_inputs = self._owned_inputs, None
                resources.close()
