"""Binary Ninja Personal adapter using the native GUI's static Python bridge."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import platform
import queue
import shutil
import subprocess
import sys
import threading
import uuid
from typing import Callable, Dict, Iterator, List, Optional

from clawmark.backends.binaryninja_bridge.protocol import (
    MAX_MESSAGE,
    PAGE_SIZE,
    SCHEMA,
    runtime_hash,
)
from clawmark.inputs import (
    INPUT_POLICY,
    InputSnapshot,
    input_snapshot,
    input_timeout,
    verify_input,
)
from clawmark.reconstruction.store import atomic_json, fingerprint
from clawmark.backends.errors import (
    BackendError,
    InvalidSettings,
    ResourceLimit,
    remote_error,
)
from clawmark.backends.settings import analysis_options, integer_setting


def _host_output(
    command: List[str], run: Optional[Callable[[List[str]], str]] = None
) -> str:
    return (
        run(command) if run else subprocess.check_output(command, text=True, timeout=15)
    ).strip()


def host_python(run: Optional[Callable[[List[str]], str]] = None) -> str:
    configured = os.getenv("BINARYNINJA_PYTHON")
    if configured:
        if os.name != "nt" and ":\\" in configured:
            return _host_output(["wslpath", "-u", configured], run)
        return configured
    if os.name == "nt" or "microsoft" not in platform.release().lower():
        return sys.executable
    candidate = shutil.which("python.exe")
    if candidate and "WindowsApps" not in candidate:
        return candidate
    powershell = shutil.which("powershell.exe")
    if powershell:
        candidate = _host_output(
            [
                powershell,
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "(Get-Command python.exe -ErrorAction Stop).Source",
            ],
            run,
        )
        if candidate and "WindowsApps" not in candidate:
            return _host_output(["wslpath", "-u", candidate], run)
    raise InvalidSettings(
        "Set BINARYNINJA_PYTHON to a Windows Python executable; see docs/guides/BINARYNINJA.md"
    )


def host_path(
    path: Path, executable: str, run: Optional[Callable[[List[str]], str]] = None
) -> str:
    if os.name != "nt" and executable.lower().endswith(".exe"):
        return _host_output(["wslpath", "-w", str(path.resolve())], run)
    return str(path.resolve())


def bridge_command(
    command: str, run: Optional[Callable[[List[str]], str]] = None
) -> List[str]:
    executable = host_python(run)
    launcher = Path(__file__).with_name("binaryninja_bridge") / "launch.py"
    return [executable, "-u", host_path(launcher, executable, run), command]


class BinaryNinjaBackend:
    def __init__(
        self,
        cache_dir: str = ".clawmark-cache",
        *,
        session_journal: Optional[Path] = None,
    ):
        self.cache_dir = Path(cache_dir).resolve()
        self.shared_dir = Path(
            os.getenv("BINARYNINJA_SHARED_DIR", ".clawmark-cache/binaryninja-bridge")
        ).resolve()
        self.timeout = integer_setting(
            "BINARYNINJA_ANALYSIS_TIMEOUT", 300, maximum=86400
        )
        self.decompile_timeout = integer_setting(
            "BINARYNINJA_DECOMPILE_TIMEOUT", 60, maximum=86400
        )
        configured = analysis_options("BINARYNINJA_ANALYSIS_OPTIONS")
        # Explicit full analysis; no native default size exclusion. Unknown
        # operations still remain diagnostics instead of repaired-away bodies.
        self.options = {
            "analysis.mode": "full",
            "analysis.limits.maxFunctionSize": 0,
            **configured,
        }
        self.process = None
        self.responses = queue.Queue()
        self.sequence = 0
        self.session = None
        self.broken = False
        self.facts = {}
        self.decompiled = {}
        self.native_metrics = {}
        self._prepared_input: Optional[InputSnapshot] = None
        self.session_journal = session_journal

    def _start(self) -> None:
        if self.process is not None:
            if self.process.poll() is None and not self.broken:
                return
            raise BackendError(
                "Binary Ninja relay is unavailable; create a new backend session"
            )
        self.command = bridge_command("relay")
        self.responses = queue.Queue()
        self.process = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        process, responses = self.process, self.responses

        def read():
            try:
                while True:
                    line = process.stdout.readline(MAX_MESSAGE + 1)
                    if not line:
                        raise BackendError(
                            "Binary Ninja relay exited; run clawmark-binaryninja doctor"
                        )
                    if len(line) > MAX_MESSAGE:
                        raise ResourceLimit(
                            "Binary Ninja response exceeds the 128 MiB limit"
                        )
                    responses.put(json.loads(line))
            except (OSError, ValueError, RuntimeError) as error:
                responses.put(error)

        threading.Thread(
            target=read, name="Binary Ninja responses", daemon=True
        ).start()

    def _rpc(self, operation: str, seconds: Optional[int] = None, **payload):
        self._start()
        self.sequence += 1
        seconds = seconds or self.decompile_timeout
        packet = {
            "id": self.sequence,
            "operation": operation,
            "seconds": seconds,
            **payload,
        }
        if self.session is not None:
            packet["session"] = self.session
        encoded = (json.dumps(packet, ensure_ascii=False) + "\n").encode()
        if len(encoded) > MAX_MESSAGE:
            raise ResourceLimit("Binary Ninja request exceeds the 128 MiB limit")
        try:
            self.process.stdin.write(encoded)
            self.process.stdin.flush()
            response = self.responses.get(timeout=seconds + 15)
        except (OSError, queue.Empty) as error:
            self.broken = True
            raise ResourceLimit(
                "Binary Ninja bridge lost its session; completed functions remain cached"
            ) from error
        if isinstance(response, Exception):
            self.broken = True
            raise response
        if (
            not isinstance(response, dict)
            or response.get("id") != self.sequence
            or ("result" in response) == ("error" in response)
        ):
            self.broken = True
            raise ValueError(
                "Binary Ninja bridge returned a malformed or unsynchronized response"
            )
        if "error" in response:
            error = remote_error(response)
            if response.get("transport_error") or error.code == "session_expired":
                self.broken = True
            if isinstance(error, ResourceLimit):
                self.broken = True
            raise error
        return response["result"]

    def identity(self) -> Dict:
        native = self._rpc("identity", seconds=10)
        if (
            native.get("bridge_schema") != SCHEMA
            or native.get("extractor_sha256") != runtime_hash()
            or native.get("input_policy") != INPUT_POLICY
        ):
            raise InvalidSettings(
                "Binary Ninja plugin is outdated; run clawmark-binaryninja install and restart the GUI"
            )
        return {
            **native,
            "analysis_options": self.options,
            "analysis_timeout": self.timeout,
            "decompile_timeout": self.decompile_timeout,
        }

    @contextmanager
    def deadline(self, seconds: int = 60):
        # Every GUI request has native cancellation and a separate parent deadline.
        yield

    def _collection(self, field: str, total: int):
        values, offset = [], 0
        while offset < total:
            page = self._rpc("facts", field=field, offset=offset, limit=PAGE_SIZE)
            items = page.get("items")
            if (
                not isinstance(items, list)
                or not items
                or len(items) > PAGE_SIZE
                or page.get("total") != total
            ):
                raise ValueError(
                    f"Invalid or incomplete Binary Ninja metadata page: {field}"
                )
            values.extend(items)
            offset += len(items)
            expected = offset if offset < total else None
            if offset > total or page.get("next") != expected:
                raise ValueError(
                    f"Binary Ninja metadata pagination lost synchronization: {field}"
                )
        return dict(values) if field in ("str_map", "call_graph", "layouts") else values

    def open_binary(self, file_path: str, deep: bool = False) -> bool:
        if self.session is not None:
            self.close()
        if self._prepared_input is not None:
            snapshot = self._prepared_input
            if Path(file_path).resolve() not in (snapshot.path, snapshot.original_path):
                raise ValueError("Prepared input belongs to a different binary")
            self.verify_inputs()
            return self._open_snapshot(snapshot)
        with input_snapshot(Path(file_path)) as snapshot:
            return self._open_snapshot(snapshot)

    @contextmanager
    def prepare_input(self, snapshot: InputSnapshot) -> Iterator[None]:
        if self._prepared_input is not None:
            raise RuntimeError("Binary Ninja inputs are already prepared")
        self._prepared_input = snapshot
        try:
            yield
        finally:
            try:
                self.close()
            finally:
                self._prepared_input = None

    def verify_inputs(self) -> None:
        if self._prepared_input is None:
            raise RuntimeError("Binary Ninja has no prepared input")
        self._prepared_input.verify()

    def _open_snapshot(self, snapshot: InputSnapshot) -> bool:
        identity = self.identity()
        binary_hash = snapshot.sha256
        verification = snapshot.verification_record()
        native_identity = {
            key: identity[key]
            for key in (
                "version",
                "analysis_options",
                "analysis_defaults",
                "native_policy",
                "input_policy",
            )
        }
        # Separate trial cache namespaces remain separate even when their WSL
        # paths must be staged through the same Windows-accessible directory.
        directory = (
            self.shared_dir
            / fingerprint(str(self.cache_dir))
            / fingerprint([binary_hash, native_identity])
        )
        directory.mkdir(parents=True, exist_ok=True)
        source = directory / "source.bin"
        if not source.exists():
            with input_snapshot(snapshot.path, parent=directory) as staged:
                verify_input(staged.path, verification)
                os.replace(staged.path, source)
        verify_input(source, verification)
        self.session = uuid.uuid4().hex
        if self.session_journal is not None:
            atomic_json(
                self.session_journal,
                {
                    "backend": "binaryninja",
                    "session": self.session,
                    "staging": str(directory),
                },
            )
        result = self._rpc(
            "open",
            seconds=self.timeout,
            source=host_path(source, self.command[0]),
            directory=host_path(directory, self.command[0]),
            sha256=binary_hash,
            input_verification=verification,
            verification_timeout=input_timeout(),
            native_identity=native_identity,
            options=self.options,
        )
        if (
            result.get("session") != self.session
            or result.get("sha256") != binary_hash
            or result.get("input_verification") != verification
        ):
            self.broken = True
            raise ValueError("Binary Ninja opened a different binary/session")
        verify_input(source, verification)
        self.native_metrics = {
            key: result[key]
            for key in (
                "native_cache_hit",
                "analysis_seconds",
                "effective_analysis_settings",
            )
        }
        self.facts = {"binary_info": result["binary_info"]}
        for field, count in result["counts"].items():
            if type(count) is not int or count < 0:
                raise ValueError("Invalid Binary Ninja metadata count")
            self.facts[field] = self._collection(field, count)
        if not self.facts.get("functions"):
            raise ValueError("Binary Ninja returned no usable functions")
        return True

    def get_binary_info(self, file_path: str) -> Dict:
        return self.facts["binary_info"]

    def get_backend_metrics(self) -> Dict:
        return dict(self.native_metrics)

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

    def get_type_layouts(self) -> Dict:
        return self.facts["layouts"]

    def read_bytes_at(self, address: str, size: int) -> str:
        if type(size) is not int or not 0 < size <= 65536:
            raise ValueError("Data-object read must be between 1 and 65536 bytes")
        return self._rpc("read_bytes", address=hex(int(address, 0)), size=size)

    def decompile_function(
        self, function_address: str, decompiler: str = "auto"
    ) -> str:
        if decompiler != "auto":
            raise ValueError("Binary Ninja does not accept radare2 decompiler commands")
        address = hex(int(function_address, 0))
        result = self._rpc("decompile", address=address)
        if (
            not isinstance(result, dict)
            or not isinstance(result.get("code"), str)
            or not isinstance(result.get("evidence"), dict)
        ):
            raise ValueError("Malformed Binary Ninja decompilation")
        self.decompiled[address] = result
        return result["code"]

    def get_function_signature(self, function_address: str) -> str:
        return self.decompiled[hex(int(function_address, 0))]["signature"]

    def get_function_evidence(self, address: str, *, normalized: bool = False) -> Dict:
        address = hex(int(address, 0))
        if normalized:
            return self._rpc("decompile", address=address, normalized=True)["evidence"]
        return self.decompiled[address]["evidence"]

    @property
    def active_decompiler(self) -> str:
        return "binaryninja"

    def is_alive(self) -> bool:
        return (
            self.process is not None and self.process.poll() is None and not self.broken
        )

    def close(self) -> None:
        if self.process is None:
            return
        try:
            if self.is_alive() and self.session:
                self._rpc("close", seconds=10)
        except (OSError, RuntimeError, ValueError, TimeoutError):
            pass
        finally:
            self.process.stdin.close()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=10)
            self.process.stdout.close()
            self.process.stderr.close()
            self.process = None
            self.session = None
            self.broken = False

    def close_checked(self) -> None:
        """Diagnostics require an acknowledged close before deleting staging.

        Keep the session identity if acknowledgement fails. The diagnostic owner
        retains its directory; the relay's disconnect cancellation remains a
        best-effort fallback, not evidence that it is safe to delete the files.
        """
        if self.session:
            if not self.is_alive():
                raise BackendError(
                    "Cannot confirm GUI session cleanup", code="cleanup_incomplete"
                )
            self._rpc("close", seconds=5)
            self.session = None
            if self.session_journal is not None:
                self.session_journal.unlink(missing_ok=True)
        self.close()


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(
        description="Install or check the Binary Ninja GUI bridge"
    )
    parser.add_argument("action", choices=("install", "doctor"))
    args = parser.parse_args()
    if args.action == "doctor":
        from clawmark.diagnostics.service import DoctorOptions, diagnose, render_report

        report = diagnose(
            DoctorOptions(backend="binaryninja", probe=True, bridge_only=True)
        )
        if report["exit_code"]:
            print(render_report(report), file=sys.stderr)
            raise SystemExit(report["exit_code"])
        identity = dict(report["native"]["identity"])
        for key in ("analysis_options", "analysis_timeout", "decompile_timeout"):
            identity.pop(key, None)
        print(json.dumps(identity, indent=2))
    else:
        subprocess.run([*bridge_command("setup"), args.action], check=True)


if __name__ == "__main__":
    main()
