"""Shared, bounded readiness checks for the CLI, setup, and bridge doctor."""

from dataclasses import asdict, dataclass, field
from importlib.metadata import PackageNotFoundError, version
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time
from typing import Callable, Dict, List, Optional

from clawmark.backends.base import BACKENDS, DEFAULT_BACKEND
from clawmark.backends.capabilities import backend_capabilities
from clawmark.backends.errors import (
    BackendError,
    Cancelled,
    InvalidSettings,
    MissingTool,
    ResourceLimit,
    failure_details,
    remote_error,
)
from clawmark.backends.settings import integer_setting
from clawmark.diagnostics.process import run_command
from clawmark.diagnostics.target import target_header
from clawmark.inputs import InputSnapshot, input_snapshot, verify_input
from clawmark.llm.configuration import CLI_PROVIDERS, validate_provider_settings
from clawmark.validation.target import find_clang, target_triple


@dataclass(frozen=True)
class DoctorOptions:
    backend: str = DEFAULT_BACKEND
    probe: bool = False
    target: Optional[str] = None
    require_provider: bool = False
    timeout: float = 60
    bridge_only: bool = False

    def __post_init__(self):
        if self.backend not in BACKENDS:
            raise InvalidSettings("Backend must be ghidra, binaryninja, or radare2")
        if not 0 < self.timeout <= 86400:
            raise InvalidSettings(
                "Diagnostic timeout must be between 0 and 86400 seconds"
            )
        if self.bridge_only and (self.backend != "binaryninja" or self.target):
            raise InvalidSettings(
                "Bridge-only diagnostics require Binary Ninja and no target"
            )


@dataclass
class Check:
    id: str
    status: str
    required: bool
    summary: str
    details: Dict = field(default_factory=dict)
    failure: Optional[Dict] = None
    remediation: Optional[str] = None


class Doctor:
    def __init__(self, options: DoctorOptions):
        self.options = options
        self.expires = time.monotonic() + options.timeout
        self.checks: List[Check] = []
        self.target = None
        self.native = None
        self.interrupted = False
        self.clang = None

    def remaining(self) -> float:
        if self.interrupted:
            raise Cancelled("Diagnostic operation interrupted")
        seconds = self.expires - time.monotonic()
        if seconds <= 0:
            raise ResourceLimit("Diagnostic work deadline exceeded; increase --timeout")
        return seconds

    def check(
        self,
        name: str,
        operation: Callable[[], Dict],
        *,
        required: bool = True,
        remediation: Optional[str] = None,
    ) -> bool:
        if self.interrupted:
            self.unknown(name, "Not checked after interruption")
            return False
        try:
            self.remaining()
            details = operation()
            self.checks.append(
                Check(name, "pass", required, "Local check passed", details)
            )
            return True
        except (Exception, KeyboardInterrupt) as error:
            failure = failure_details(error)
            self.interrupted |= failure["category"] == "cancelled"
            # Only explicitly owned failure messages are safe to publish. Raw
            # subprocess output and configuration values never enter a report.
            message = (
                str(error)
                if isinstance(error, BackendError)
                else f"Check failed ({type(error).__name__})"
            )
            self.checks.append(
                Check(
                    name,
                    "fail",
                    required,
                    message,
                    failure=failure,
                    remediation=remediation,
                )
            )
            return False

    def unknown(self, name: str, summary: str, details: Optional[Dict] = None) -> None:
        self.checks.append(Check(name, "unverified", False, summary, details or {}))

    def command(self, command: List[str], *, seconds: float = 10) -> str:
        result = run_command(command, min(seconds, self.remaining()))
        if result.failure:
            raise result.failure
        if result.returncode:
            raise BackendError(
                "Local tool check failed; verify the configured installation"
            )
        return result.stdout + "\n" + result.stderr

    def executable(self, executable: str, flag: str = "--version") -> Dict:
        resolved = shutil.which(executable)
        if not resolved:
            raise MissingTool("Required executable was not found")
        output = self.command([resolved, flag])
        match = re.search(r"\b\d+(?:\.\d+)+\b", output)
        if match is None:
            raise BackendError("Executable returned no recognizable version")
        return {"path": resolved, "version": match.group()}

    @staticmethod
    def package(name: str, expected: Optional[str] = None) -> Dict:
        try:
            actual = version(name)
        except PackageNotFoundError:
            raise MissingTool(
                f"Python package {name} is missing; install ClawMark's dependencies"
            ) from None
        if expected and actual != expected:
            raise InvalidSettings(
                f"{name} {expected} is required; installed version is {actual}"
            )
        return {"package": name, "version": actual}

    def ghidra(self) -> None:
        from clawmark.backends.ghidra import GhidraBackend

        def installation():
            identity = GhidraBackend().identity()
            root = Path(os.environ["GHIDRA_INSTALL_DIR"])
            for relative in (
                "support/launch.properties",
                "support/LaunchSupport.jar",
                "Ghidra/Framework/Utility/lib/Utility.jar",
            ):
                if not (root / relative).is_file():
                    raise InvalidSettings(
                        f"Ghidra installation is incomplete: missing {relative}"
                    )
            return {key: identity[key] for key in ("version", "pyghidra")}

        installed = self.check(
            "ghidra.installation",
            installation,
            remediation="Set GHIDRA_INSTALL_DIR to the pinned installation; see docs/guides/GHIDRA.md",
        )
        self.check("ghidra.jpype", lambda: self.package("JPype1", "1.5.2"))
        if installed:
            self.check(
                "ghidra.java",
                self.java,
                remediation="Configure a full JDK 21+; use --probe to verify launcher selection and JVM startup",
            )

    def java(self) -> Dict:
        # Match the pinned launcher's override precedence without invoking
        # LaunchSupport's -save action or importing PyGhidra/JPype in this process.
        override = os.getenv("JAVA_HOME_OVERRIDE")
        properties = (
            Path(os.environ["GHIDRA_INSTALL_DIR"]) / "support/launch.properties"
        )
        with properties.open(encoding="utf-8") as stream:
            text = stream.read(65537)
        if len(text) > 65536:
            raise ResourceLimit("Ghidra launch properties exceed the diagnostic limit")
        for line in text.splitlines():
            _, _, value = line.partition("JAVA_HOME_OVERRIDE=")
            if value:
                override = value.strip('"')
        if override:
            root = Path(override) / "bin"
            java = self.executable(str(root / "java"), "-version")
            javac = self.executable(str(root / "javac"), "-version")
            if (
                int(java["version"].split(".")[0]) < 21
                or int(javac["version"].split(".")[0]) < 21
            ):
                raise InvalidSettings(
                    "The configured Ghidra Java override requires a full JDK 21+"
                )
            return {
                "selection": "override",
                "java": java,
                "javac": javac,
                "jvm_startup": "unverified",
            }
        bootstrap = shutil.which("java")
        if bootstrap:
            try:
                java = self.executable(bootstrap, "-version")
            except (Cancelled, ResourceLimit):
                raise
            except BackendError:
                bootstrap = None
        if not bootstrap:
            home = os.getenv("JAVA_HOME")
            if not home:
                raise MissingTool("Java is absent from PATH and JAVA_HOME")
            java = self.executable(str(Path(home) / "bin/java"), "-version")
        self.unknown(
            "ghidra.jdk_selection",
            "LaunchSupport selects the effective JDK at runtime; use --probe",
        )
        return {
            "bootstrap_java": java,
            "effective_jdk": "unverified",
            "jvm_startup": "unverified",
        }

    def binaryninja(self) -> None:
        from clawmark.backends.binaryninja import BinaryNinjaBackend, bridge_command

        def installation():
            BinaryNinjaBackend()  # Parse settings only; no identity() or bridge startup.
            output = self.command(
                [*bridge_command("setup", run=self.command), "check"],
                seconds=self.remaining(),
            )
            result = json.loads(output)
            if "error" in result:
                raise remote_error(result)
            return result["result"]

        self.check(
            "binaryninja.installation",
            installation,
            remediation="Run clawmark-binaryninja install on the GUI host; verify BINARYNINJA_PYTHON",
        )

    def compiler(self) -> Dict:
        from clawmark.validation.compiler import find_c_compiler

        try:
            self.clang = find_clang()
        except ValueError:
            raise InvalidSettings(
                "CLANG_PATH does not name an executable compiler"
            ) from None
        selected = self.clang or find_c_compiler()
        if not selected:
            raise MissingTool("No C compiler found; install Clang or GCC")
        return {
            **self.executable(selected),
            "syntax": "available",
            "target_ast_layout": "available" if self.clang else "unavailable",
        }

    def provider(self) -> Dict:
        from clawmark.backends.settings import integer_setting

        timeout = (
            integer_setting("API_TIMEOUT", 30) if os.getenv("API_TIMEOUT") else None
        )
        name = validate_provider_settings(
            os.getenv("AI_PROVIDER", "huggingface"),
            os.getenv("AI_API_KEY") or os.getenv("HUGGINGFACE_TOKEN"),
            os.getenv("AI_BASE_URL"),
            timeout,
            os.getenv("AI_CLI_PATH"),
            require_huggingface_key=True,
        )
        integer_setting("MAX_RETRIES", 3)
        if name not in CLI_PROVIDERS:
            dependency = {
                "huggingface": "huggingface-hub",
                "anthropic": "anthropic",
            }.get(name, "openai")
            self.package(dependency)
        return {
            "provider": name,
            "configuration": "valid",
            "credentials": "presence_only",
            "authentication": "unverified",
            "model_access": "unverified",
            "connectivity": "unverified",
        }

    @staticmethod
    def reconstruction_settings() -> Dict:
        for name, default, minimum in (
            ("MAX_LLM_CALLS", 100, 0),
            ("LLM_WORKERS", 1, 1),
            ("ANALYSIS_TIMEOUT", 60, 1),
            ("MIN_FUNCTION_SIZE", 0, 0),
            ("MAX_PROMPT_BYTES", 48000, 1),
            ("MAX_CONTEXT_BYTES", 8000, 1),
            ("MAX_CONTEXT_STRING_BYTES", 256, 1),
        ):
            integer_setting(name, default, minimum=minimum)
        if os.getenv("SYMBOL_FILES", "off") not in ("off", "local", "download"):
            raise InvalidSettings("SYMBOL_FILES must be off, local, or download")
        return {"settings": "valid"}

    def probe(self, snapshot: Optional[InputSnapshot]) -> Dict:
        # Binary Ninja needs a directory visible to the GUI's host Python. On
        # WSL the existing configured staging parent or cwd provides that path.
        parent = None
        if self.options.backend == "binaryninja" and snapshot is not None:
            parent = (
                str(Path(os.environ["BINARYNINJA_SHARED_DIR"]).resolve().parent)
                if os.getenv("BINARYNINJA_SHARED_DIR")
                else str(Path.cwd())
            )
        self.remaining()
        root = Path(tempfile.mkdtemp(prefix="clawmark-doctor-", dir=parent))
        clean = True
        try:
            seconds = self.remaining()
            packet = {
                "backend": self.options.backend,
                "root": str(root),
                "seconds": seconds,
                "source": str(snapshot.path) if snapshot else None,
                "original": str(snapshot.original_path) if snapshot else None,
                "verification": snapshot.verification_record() if snapshot else None,
            }
            clean = False
            try:
                result = run_command(
                    [sys.executable, "-m", "clawmark.diagnostics.probe"],
                    seconds,
                    input_text=json.dumps(packet),
                    graceful=True,
                )
            except MissingTool:
                clean = True  # Popen failed; no native owner ever started.
                raise
            try:
                reply = json.loads(result.stdout)
            except ValueError:
                reply = {}
            clean = not result.forced and reply.get("cleanup_complete") is True
            if "result" in reply:
                self.native = reply["result"]
            if result.failure:
                raise result.failure
            if "error" in reply:
                raise remote_error(reply)
            if result.returncode or "result" not in reply:
                raise BackendError("Native probe did not return a valid result")
            if snapshot:
                verify_input(
                    snapshot.path,
                    snapshot.verification_record(),
                    timeout=self.remaining(),
                )
            return reply["result"]
        finally:
            if clean:
                try:
                    shutil.rmtree(root)
                except OSError:
                    clean = False
            if not clean:
                self.checks.append(
                    Check(
                        "probe.cleanup",
                        "fail",
                        True,
                        "Native cleanup was not confirmed; retained the owned diagnostic directory",
                        {"retained_directory": str(root)},
                        failure={
                            "category": "analysis_failure",
                            "code": "cleanup_incomplete",
                        },
                        remediation="Close only the diagnostic session before removing this directory",
                    )
                )

    def inspect_target(self) -> None:
        if not Path(self.options.target).is_file():
            raise BackendError(
                "Target must name a readable regular file", code="invalid_target"
            )
        with input_snapshot(
            Path(self.options.target), timeout=self.remaining()
        ) as snapshot:
            self.target = {
                "path": str(snapshot.original_path),
                "input": snapshot.verification_record(),
            }
            self.target["header"] = target_header(snapshot.path)
            triple = target_triple(self.target["header"])
            self.target["compiler_triple"] = triple
            self.target["applicability"] = "unknown"
            imported = False
            if not triple or not self.clang:
                self.unknown(
                    "target.compiler",
                    "Target-aware AST/layout validation is unavailable for this header/compiler combination",
                )
            if self.options.probe and self.backend_ready():
                if self.check(
                    "native.probe",
                    lambda: self.probe(snapshot),
                    remediation="Inspect the selected backend configuration and increase --timeout if needed",
                ):
                    imported = True
            else:
                self.unknown(
                    "target.native",
                    "Native import is unverified; use --probe with a ready backend",
                )
            self.unknown(
                "target.decompilation",
                "Function bodies and native evidence were not collected by this diagnostic operation",
            )
            verify_input(
                snapshot.path, snapshot.verification_record(), timeout=self.remaining()
            )
            if imported:
                self.target["applicability"] = "imported"

    def backend_ready(self) -> bool:
        return not self.interrupted and not any(
            check.required
            and check.status == "fail"
            and check.id.startswith(self.options.backend + ".")
            for check in self.checks
        )

    def run(self) -> Dict:
        if not self.options.bridge_only:
            self.check("python.dotenv", lambda: self.package("python-dotenv"))
            self.check("python.colorama", lambda: self.package("colorama"))
            self.check("reconstruction.settings", self.reconstruction_settings)
        if self.options.backend == "ghidra":
            self.ghidra()
        elif self.options.backend == "binaryninja":
            self.binaryninja()
        else:
            self.check("radare2.package", lambda: self.package("r2pipe"))
            self.check(
                "radare2.executable",
                lambda: self.executable("r2", "-v"),
                remediation="Install radare2 and expose r2 on PATH",
            )
        if not self.options.bridge_only:
            self.check(
                "compiler",
                self.compiler,
                remediation="Install Clang or GCC; CLANG_PATH selects target-aware Clang",
            )
            self.check(
                "provider",
                self.provider,
                required=self.options.require_provider,
                remediation="Check AI_PROVIDER and its required settings; credentials and authentication are never tested",
            )
        if self.options.target:
            self.check("target.preflight", lambda: self.inspect_target() or self.target)
        elif self.options.probe and self.backend_ready():
            self.check(
                "native.probe",
                lambda: self.probe(None),
                remediation="Verify the selected native installation; Binary Ninja requires its running GUI",
            )
        else:
            self.unknown("native.probe", "Native runtime was not probed; use --probe")
        capabilities = [backend_capabilities(name) for name in BACKENDS]
        selected = next(
            item for item in capabilities if item["backend"] == self.options.backend
        )
        selected["readiness"] = (
            "local_checks_passed" if self.backend_ready() else "unavailable"
        )
        if any(
            check.id == "native.probe" and check.status == "pass"
            for check in self.checks
        ):
            selected["readiness"] = "runtime_verified"
        elif any(
            check.id == "native.probe" and check.status == "fail"
            for check in self.checks
        ):
            selected["readiness"] = "runtime_failed"
        if self.target:
            selected["target_applicability"] = self.target.get(
                "applicability", "unknown"
            )
        healthy = not any(
            check.required and check.status == "fail" for check in self.checks
        )
        return {
            "schema_version": 1,
            "backend": self.options.backend,
            "healthy": healthy,
            "exit_code": 130 if self.interrupted else (0 if healthy else 1),
            "scope": "bridge" if self.options.bridge_only else "local_reconstruction",
            "checks": [asdict(check) for check in self.checks],
            "capabilities": capabilities,
            "target": self.target,
            "native": self.native,
        }


def diagnose(options: DoctorOptions) -> Dict:
    return Doctor(options).run()


def render_report(report: Dict) -> str:
    lines = [
        f"ClawMark doctor: {report['backend']} ({'ready for checked scope' if report['healthy'] else 'checks failed'})"
    ]
    for check in report["checks"]:
        optional = " (advisory)" if not check["required"] else ""
        lines.append(f"[{check['status']}] {check['id']}{optional}: {check['summary']}")
        if check["remediation"]:
            lines.append("  " + check["remediation"])
        if check["details"]:
            lines.append("  " + json.dumps(check["details"], ensure_ascii=True))
    lines.append(
        "Evidence has not been collected; native import does not establish decompilation coverage."
    )
    return "\n".join(lines)
