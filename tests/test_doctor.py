"""Readiness, native failure contracts, and opt-in static diagnostic probes."""

from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import urllib.error

from clawmark.backends.capabilities import backend_capabilities
from clawmark.backends.errors import (
    BackendError,
    Cancelled,
    InvalidSettings,
    MissingTool,
    ResourceLimit,
    UnsupportedOperation,
    UnsupportedTarget,
    failure_details,
    remote_error,
)
from clawmark.backends.binaryninja import BinaryNinjaBackend
from clawmark.backends.binaryninja_bridge import setup
from clawmark.backends.binaryninja_bridge.relay import request
from clawmark.backends.ghidra import GhidraBackend
from clawmark.backends.radare2 import RadareAnalyzer
from clawmark.diagnostics.process import CommandResult, run_command
from clawmark.diagnostics.service import Doctor, DoctorOptions, diagnose
from clawmark.diagnostics.target import target_header
from clawmark.inputs import InputChangedError, InputCorruptError
from tests.support import codeview_pe, upx_pe_header


REPOSITORY = Path(__file__).resolve().parents[1]


def elf_header(machine=62, bits=64, endian="little"):
    header = bytearray(64)
    header[:7] = b"\x7fELF" + bytes(
        (2 if bits == 64 else 1, 1 if endian == "little" else 2, 1)
    )
    header[18:20] = machine.to_bytes(2, endian)
    offset = 52 if bits == 64 else 40
    header[offset : offset + 2] = (64 if bits == 64 else 52).to_bytes(2, endian)
    return header


class DoctorTests(unittest.TestCase):
    def setUp(self):
        self.resources = ExitStack()
        self.addCleanup(self.resources.close)
        self.resources.enter_context(
            patch.dict(
                os.environ,
                {"PATH": os.environ.get("PATH", ""), "AI_PROVIDER": "ollama"},
                clear=True,
            )
        )
        self.resources.enter_context(
            patch.object(Doctor, "package", return_value={"version": "fixture"})
        )
        self.resources.enter_context(
            patch.object(Doctor, "executable", return_value={"version": "fixture"})
        )
        self.resources.enter_context(
            patch.object(Doctor, "compiler", return_value={"syntax": "available"})
        )

    def test_default_checks_do_not_start_native_or_model_work(self):
        with (
            patch.object(
                Doctor, "probe", side_effect=AssertionError("unexpected native probe")
            ),
            patch(
                "clawmark.llm.provider.create_provider",
                side_effect=AssertionError("unexpected provider"),
            ),
            patch(
                "clawmark.backends.binaryninja_bridge.relay.request",
                side_effect=AssertionError("unexpected bridge"),
            ),
        ):
            report = diagnose(DoctorOptions(backend="radare2"))
        self.assertEqual(report["exit_code"], 0)
        self.assertIsNone(report["native"])
        capabilities = {item["backend"]: item for item in report["capabilities"]}
        self.assertEqual(capabilities["ghidra"]["readiness"], "unverified")
        self.assertEqual(capabilities["radare2"]["evidence"], "not_collected")
        layouts = next(
            op
            for op in capabilities["radare2"]["operations"]
            if op["operation"] == "type_layouts"
        )
        self.assertEqual(layouts["support"], "unsupported")
        self.assertTrue(layouts["limitations"])

    def test_provider_is_advisory_unless_required_and_secrets_are_absent(self):
        for required in (False, True):
            with patch.dict(
                os.environ,
                {
                    "AI_PROVIDER": "secret-provider-token",
                    "AI_API_KEY": "secret-key",
                    "AI_BASE_URL": "https://u:secret-password@host/token",
                },
            ):
                report = diagnose(
                    DoctorOptions(backend="radare2", require_provider=required)
                )
            self.assertEqual(report["exit_code"], int(required))
            text = json.dumps(report)
            for secret in ("secret-provider-token", "secret-key", "secret-password"):
                self.assertNotIn(secret, text)

    def test_invalid_model_budget_is_a_diagnostic(self):
        with patch.dict(os.environ, {"MAX_LLM_CALLS": "invalid"}):
            report = diagnose(DoctorOptions(backend="radare2"))
        failure = next(
            c for c in report["checks"] if c["id"] == "reconstruction.settings"
        )
        self.assertEqual(failure["failure"]["category"], "invalid_settings")
        self.assertEqual(report["exit_code"], 1)

    def test_missing_backend_does_not_select_another_engine(self):
        with (
            patch.object(
                Doctor, "executable", side_effect=MissingTool("r2 is missing")
            ),
            patch.object(Doctor, "probe") as probe,
        ):
            report = diagnose(DoctorOptions(backend="radare2", probe=True))
        self.assertEqual(report["exit_code"], 1)
        self.assertEqual(report["backend"], "radare2")
        probe.assert_not_called()

    def test_zero_retry_budget_and_invalid_prompt_limits_match_runtime_rules(self):
        for key in (
            "MAX_RETRIES",
            "MAX_PROMPT_BYTES",
            "MAX_CONTEXT_BYTES",
            "MAX_CONTEXT_STRING_BYTES",
        ):
            with self.subTest(key=key), patch.dict(os.environ, {key: "0"}):
                report = diagnose(
                    DoctorOptions(backend="radare2", require_provider=True)
                )
            self.assertEqual(report["exit_code"], 1)
            self.assertTrue(
                any(
                    check["failure"]
                    and check["failure"]["category"] == "invalid_settings"
                    for check in report["checks"]
                )
            )

    def test_cancellation_stops_new_checks_and_returns_130(self):
        with (
            patch.object(Doctor, "executable", side_effect=KeyboardInterrupt),
            patch.object(Doctor, "probe") as probe,
        ):
            report = diagnose(DoctorOptions(backend="radare2", probe=True))
        self.assertEqual(report["exit_code"], 130)
        probe.assert_not_called()
        self.assertEqual(
            next(c for c in report["checks"] if c["id"] == "compiler")["status"],
            "unverified",
        )

    def test_probe_failure_is_required_and_not_reported_as_ready(self):
        with patch.object(Doctor, "probe", side_effect=ResourceLimit("timeout")):
            report = diagnose(DoctorOptions(backend="radare2", probe=True))
        self.assertEqual(report["exit_code"], 1)
        self.assertEqual(report["capabilities"][0]["readiness"], "runtime_failed")

    def test_target_probe_uses_committed_bytes_and_keeps_scope_truthful(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "input"
            original = elf_header()
            source.write_bytes(original)

            def inspect(snapshot):
                source.write_bytes(b"replaced original")
                self.assertEqual(snapshot.path.read_bytes(), original)
                self.assertEqual(snapshot.sha256, hashlib.sha256(original).hexdigest())
                return {"target_import": "verified", "evidence": "not_collected"}

            with patch.object(Doctor, "probe", side_effect=inspect):
                report = diagnose(
                    DoctorOptions(backend="radare2", target=str(source), probe=True)
                )
            self.assertEqual(report["exit_code"], 0)
            self.assertEqual(report["target"]["applicability"], "imported")
            self.assertEqual(report["capabilities"][0]["evidence"], "not_collected")
            self.assertFalse(
                any(
                    check["id"] == "target.native" and check["status"] == "unverified"
                    for check in report["checks"]
                )
            )

    def test_corrupt_probe_input_cannot_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "input"
            source.write_bytes(elf_header())

            def corrupt(snapshot):
                snapshot.path.chmod(0o600)
                snapshot.path.write_bytes(b"corrupt")
                return {}

            with patch.object(Doctor, "probe", side_effect=corrupt):
                report = diagnose(
                    DoctorOptions(backend="radare2", target=str(source), probe=True)
                )
            self.assertEqual(report["exit_code"], 1)
            self.assertEqual(report["target"]["applicability"], "unknown")
            self.assertTrue(
                any(
                    c["failure"] and c["failure"]["code"] == "input_corrupt"
                    for c in report["checks"]
                )
            )

    def test_packed_target_blocks_native_probe(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "packed"
            source.write_bytes(upx_pe_header())
            with patch.object(Doctor, "probe") as probe:
                report = diagnose(
                    DoctorOptions(backend="radare2", target=str(source), probe=True)
                )
            probe.assert_not_called()
            self.assertEqual(report["exit_code"], 1)
            self.assertEqual(report["checks"][-1]["failure"]["code"], "packed_target")

    def test_probe_cleanup_is_acknowledged_or_directory_is_retained(self):
        for acknowledged in (True, False):
            with (
                self.subTest(acknowledged=acknowledged),
                tempfile.TemporaryDirectory() as directory,
            ):
                root = Path(directory) / "owned"
                root.mkdir()
                reply = {
                    "cleanup_complete": acknowledged,
                    "result": {"runtime": "verified"},
                }
                doctor = Doctor(DoctorOptions(backend="radare2", probe=True))
                with (
                    patch(
                        "clawmark.diagnostics.service.tempfile.mkdtemp",
                        return_value=str(root),
                    ),
                    patch(
                        "clawmark.diagnostics.service.run_command",
                        return_value=CommandResult(0, json.dumps(reply), ""),
                    ),
                ):
                    doctor.probe(None)
                self.assertEqual(root.exists(), not acknowledged)
                self.assertEqual(bool(doctor.checks), not acknowledged)

    def test_configured_java_override_is_not_substituted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "support").mkdir()
            (root / "support/launch.properties").write_text(
                'JAVA_HOME_OVERRIDE="/configured/jdk"\n'
            )
            with (
                patch.dict(
                    os.environ,
                    {"GHIDRA_INSTALL_DIR": directory, "JAVA_HOME_OVERRIDE": "/env/jdk"},
                ),
                patch.object(
                    Doctor, "executable", return_value={"version": "21.0.1"}
                ) as executable,
            ):
                result = Doctor(DoctorOptions()).java()
            self.assertEqual(result["selection"], "override")
            self.assertEqual(
                executable.call_args_list[0].args[0], "/configured/jdk/bin/java"
            )


class FailureContractTests(unittest.TestCase):
    def test_wire_categories_and_input_codes_round_trip(self):
        for error_type in (
            BackendError,
            Cancelled,
            InvalidSettings,
            MissingTool,
            ResourceLimit,
            UnsupportedOperation,
            UnsupportedTarget,
            InputChangedError,
            InputCorruptError,
        ):
            with self.subTest(error_type=error_type):
                original = error_type("example")
                restored = remote_error(
                    {"error": "example", "failure": failure_details(original)}
                )
                self.assertEqual(failure_details(restored), failure_details(original))
        legacy = remote_error({"error": "TimeoutError: legacy unstructured payload"})
        self.assertEqual(failure_details(legacy)["category"], "analysis_failure")
        malformed = remote_error(
            {"error": "bad packet", "failure": {"category": [], "code": {}}}
        )
        self.assertEqual(failure_details(malformed)["category"], "analysis_failure")

    def test_ghidra_transport_preserves_structured_remote_error(self):
        backend = GhidraBackend()
        backend.process = Mock()
        backend.process.poll.return_value = None
        backend.buffer = (
            json.dumps(
                {
                    "id": 1,
                    "error": "bad option",
                    "failure": failure_details(InvalidSettings("bad option")),
                }
            ).encode()
            + b"\n"
        )
        with patch("clawmark.backends.ghidra.selectors.DefaultSelector"):
            with self.assertRaises(InvalidSettings):
                backend._rpc("open")

    def test_binaryninja_transport_preserves_deadline_category(self):
        backend = BinaryNinjaBackend()
        backend.process = Mock()
        backend.responses.put(
            {
                "id": 1,
                "error": "native deadline",
                "failure": failure_details(ResourceLimit("deadline")),
            }
        )
        with patch.object(backend, "_start"):
            with self.assertRaises(ResourceLimit):
                backend._rpc("open")
        self.assertTrue(backend.broken)

    def test_radare_boolean_open_retains_missing_tool_failure(self):
        backend = RadareAnalyzer()
        with patch(
            "clawmark.backends.radare2.r2pipe.open", side_effect=FileNotFoundError("r2")
        ):
            self.assertFalse(backend.open_binary("fixture"))
        with self.assertRaises(MissingTool):
            backend.raise_last_failure()

    def test_relay_deadlines_and_http_failures_preserve_categories(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "connection.json").write_text(
                json.dumps({"schema": 1, "port": 23456, "token": "fixture-token"})
            )
            cases = (
                (TimeoutError(), ResourceLimit),
                (urllib.error.URLError(TimeoutError()), ResourceLimit),
                (
                    urllib.error.HTTPError(
                        "http://127.0.0.1", 413, "too large", {}, None
                    ),
                    ResourceLimit,
                ),
                (
                    urllib.error.HTTPError(
                        "http://127.0.0.1", 401, "unauthorized", {}, None
                    ),
                    InvalidSettings,
                ),
            )
            for error, expected in cases:
                with (
                    self.subTest(error=error),
                    patch(
                        "clawmark.backends.binaryninja_bridge.relay.user_directory",
                        return_value=root,
                    ),
                    patch(
                        "clawmark.backends.binaryninja_bridge.relay.urllib.request.build_opener"
                    ) as opener,
                ):
                    opener.return_value.open.side_effect = error
                    with self.assertRaises(expected):
                        request({"id": 1, "operation": "identity"})

    def test_bridge_installation_check_is_local_and_detects_stale_runtime(self):
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(
                setup, "user_directory", return_value=Path(directory) / "clawmark"
            ),
            patch.object(setup, "request", side_effect=AssertionError("GUI contacted")),
        ):
            with self.assertRaises(MissingTool):
                setup.check_installation()
            plugin = setup.install()
            self.assertEqual(setup.check_installation()["gui"], "unverified")
            (plugin / "runtime/server.py").write_text("# stale bridge\n")
            with self.assertRaises(InvalidSettings):
                setup.check_installation()

    def test_strict_gui_cleanup_keeps_session_on_missing_acknowledgement(self):
        backend = BinaryNinjaBackend()
        backend.session = "owned-diagnostic-session"
        with patch.object(backend, "is_alive", return_value=False):
            with self.assertRaises(BackendError):
                backend.close_checked()
        self.assertEqual(backend.session, "owned-diagnostic-session")


class HeaderTests(unittest.TestCase):
    def test_known_headers_preserve_architecture_and_byte_order(self):
        pe = bytearray(codeview_pe())
        struct.pack_into("<H", pe, 132, 0x8664)
        macho = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x100000C, 0, 2, 0, 0, 0, 0)
        cases = (
            (elf_header(), "elf", "x86_64", "little"),
            (elf_header(183, endian="big"), "elf", "aarch64", "big"),
            (pe, "pe", "x86_64", "little"),
            (macho, "mach-o", "aarch64", "little"),
        )
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "header"
            for data, fmt, arch, endian in cases:
                source.write_bytes(data)
                result = target_header(source)
                self.assertEqual(
                    (result["format"], result["architecture"], result["endianness"]),
                    (fmt, arch, endian),
                )

    def test_truncated_headers_fail_and_unrecognized_formats_remain_unknown(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "header"
            for data in (b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe"):
                source.write_bytes(data)
                with self.assertRaises(BackendError):
                    target_header(source)
            source.write_bytes(b"unrecognized container")
            self.assertEqual(target_header(source)["format"], "unknown")
            source.write_bytes(elf_header(0xFFFF))
            self.assertEqual(target_header(source)["architecture"], "unknown")


class DoctorEntrypointTests(unittest.TestCase):
    def test_doctor_can_report_missing_dependencies_without_site_packages(self):
        script = (
            "import sys; sys.path.insert(0, "
            + repr(str(REPOSITORY / "src"))
            + "); from clawmark.cli import main; raise SystemExit(main())"
        )
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [sys.executable, "-I", "-S", "-c", script, "doctor", "--json"],
                cwd=directory,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(result.returncode, 1, result.stderr)
            report = json.loads(result.stdout)
            for dependency in ("python.dotenv", "python.colorama"):
                check = next(
                    item for item in report["checks"] if item["id"] == dependency
                )
                self.assertEqual(check["failure"]["category"], "missing_tool")
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_doctor_from_other_directory_reports_bad_configuration_as_json(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".env").write_text(
                "MAX_LLM_CALLS=bad\nAI_PROVIDER=secret-provider\nAI_API_KEY=secret-key\nGHIDRA_INSTALL_DIR=/missing\n"
            )
            env = os.environ.copy()
            for key in (
                "MAX_LLM_CALLS",
                "AI_PROVIDER",
                "AI_API_KEY",
                "GHIDRA_INSTALL_DIR",
                "PYTHON_DOTENV_DISABLED",
            ):
                env.pop(key, None)
            for launcher in (
                [sys.executable, "-m", "clawmark"],
                [sys.executable, str(REPOSITORY / "clawmark.py")],
                [str(Path(sys.executable).with_name("clawmark"))],
            ):
                result = subprocess.run(
                    [*launcher, "doctor", "--json"],
                    cwd=root,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                report = json.loads(result.stdout)
                self.assertEqual(report["schema_version"], 1)
                self.assertTrue(
                    any(
                        c["id"] == "reconstruction.settings" and c["status"] == "fail"
                        for c in report["checks"]
                    )
                )
                self.assertNotIn("secret-provider", result.stdout + result.stderr)
                self.assertNotIn("secret-key", result.stdout + result.stderr)
                self.assertEqual(list(root.iterdir()), [root / ".env"])

    def test_invalid_cli_arguments_exit_two(self):
        for arguments in (
            ("--timeout", "0"),
            ("--timeout", "nan"),
            ("--backend", "unknown"),
        ):
            result = subprocess.run(
                [sys.executable, "-m", "clawmark", "doctor", *arguments],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(result.returncode, 2)

    def test_capability_import_does_not_initialize_a_native_or_model_library(self):
        script = "from clawmark.backends.capabilities import backend_capabilities; import sys; backend_capabilities('ghidra'); assert not any(k in sys.modules for k in ('pyghidra', 'jpype', 'binaryninja', 'openai', 'anthropic'))"
        subprocess.run([sys.executable, "-c", script], check=True, timeout=10)
        self.assertEqual(backend_capabilities("binaryninja")["readiness"], "unverified")


class ProcessTests(unittest.TestCase):
    def test_timeout_and_output_limits_are_classified(self):
        timeout = run_command(
            [sys.executable, "-c", "import time; time.sleep(10)"], 0.2
        )
        self.assertIsInstance(timeout.failure, ResourceLimit)
        output = run_command(
            [sys.executable, "-c", "import sys; sys.stdout.write('x' * 1000000)"], 5
        )
        self.assertIsInstance(output.failure, ResourceLimit)
        self.assertLessEqual(len(output.stdout), 256 * 1024)


class NativeDoctorTests(unittest.TestCase):
    def check_native(self, backend):
        self.assertIsNotNone(
            shutil.which("gcc"), "GCC is required for native diagnostic fixtures"
        )
        with tempfile.TemporaryDirectory(
            prefix="clawmark-doctor-fixture-"
        ) as directory:
            root = Path(directory)
            source, binary = root / "fixture.c", root / "fixture"
            source.write_text(
                "int committed_value(void) { return 41; }\nint main(void) { return committed_value(); }\n"
            )
            subprocess.run(
                ["gcc", "-O0", "-g", str(source), "-o", str(binary)],
                check=True,
                timeout=30,
            )
            digest = hashlib.sha256(binary.read_bytes()).hexdigest()
            env = {
                **os.environ,
                "TMPDIR": str(root),
                "AI_PROVIDER": "invalid-native-test-provider",
            }
            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "clawmark",
                    "doctor",
                    "--backend",
                    backend,
                    "--target",
                    str(binary),
                    "--probe",
                    "--timeout",
                    "120",
                    "--json",
                ],
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
                timeout=140,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report["target"]["input"]["sha256"], digest)
            self.assertEqual(report["native"]["target_import"], "verified")
            self.assertGreater(report["native"]["function_count"], 0)
            self.assertEqual(report["native"]["decompilation"], "unverified")
            self.assertEqual(hashlib.sha256(binary.read_bytes()).hexdigest(), digest)
            self.assertEqual(set(root.iterdir()), {source, binary})

    @unittest.skipUnless(
        os.getenv("CLAWMARK_TEST_GHIDRA") == "1", "opt-in Ghidra doctor integration"
    )
    def test_ghidra_static_target_probe(self):
        self.check_native("ghidra")

    @unittest.skipUnless(
        os.getenv("CLAWMARK_TEST_RADARE2") == "1", "opt-in radare2 doctor integration"
    )
    def test_radare2_static_target_probe(self):
        self.check_native("radare2")

    @unittest.skipUnless(
        os.getenv("CLAWMARK_TEST_BINARYNINJA") == "1",
        "opt-in licensed GUI doctor integration",
    )
    def test_binaryninja_static_target_probe(self):
        self.check_native("binaryninja")
