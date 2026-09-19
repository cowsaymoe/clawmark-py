"""Backend and worker-boundary tests; opt into native tests with CLAWMARK_TEST_GHIDRA=1."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from clawmark.backends.base import BinaryBackend, select_backend
from clawmark.backends.ghidra import GhidraBackend
from clawmark.backends.radare2 import RadareAnalyzer


class BackendTests(unittest.TestCase):
    def test_adapters_implement_the_same_contract(self):
        self.assertIsInstance(RadareAnalyzer(), BinaryBackend)
        self.assertIsInstance(GhidraBackend(), BinaryBackend)

    def test_explicit_decompiler_conflicts_with_ghidra(self):
        for decompiler in ("auto", "pdg", "pdc", "pdd"):
            with self.assertRaises(ValueError):
                select_backend("ghidra", decompiler)
            self.assertEqual(select_backend("radare2", decompiler), "radare2")
        self.assertEqual(select_backend("ghidra", None), "ghidra")

    def test_unsupported_pair_fails_before_starting_jvm(self):
        with tempfile.TemporaryDirectory() as directory:
            properties = Path(directory) / "Ghidra/application.properties"
            properties.parent.mkdir()
            properties.write_text("application.version=11.0\n")
            with patch("clawmark.backends.ghidra.version", return_value="3.1.0"):
                with self.assertRaisesRegex(ValueError, "Supported pair"):
                    GhidraBackend(install_dir=directory).identity()

    def worker(self, response: str) -> GhidraBackend:
        code = (
            "import json,sys,time\n"
            "for line in sys.stdin:\n"
            " request=json.loads(line)\n"
            f" {response}\n"
            " if request['operation']=='close':break\n"
        )
        adapter = GhidraBackend()
        adapter.process = subprocess.Popen(
            [sys.executable, "-u", "-c", code],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        os.set_blocking(adapter.process.stdout.fileno(), False)
        self.addCleanup(adapter.close)
        return adapter

    def test_serialized_worker_round_trip(self):
        adapter = self.worker(
            "print(json.dumps({'id':request['id'],'result':request['operation']}),flush=True)"
        )
        self.assertEqual(adapter._rpc("metadata"), "metadata")
        self.assertEqual(adapter._rpc("decompile"), "decompile")

    def test_worker_timeout_terminates_owned_process(self):
        adapter = self.worker("time.sleep(30)")
        with self.assertRaises(TimeoutError):
            adapter._rpc("decompile", timeout=0.05)
        self.assertIsNotNone(adapter.process.poll())

    def test_malformed_and_out_of_order_frames_fail_closed(self):
        for response in (
            "print('invalid',flush=True)",
            "print('[]',flush=True)",
            "print(json.dumps({'id':-1,'result':True}),flush=True)",
        ):
            adapter = self.worker(response)
            with self.assertRaises(RuntimeError):
                adapter._rpc("decompile")
            self.assertIsNotNone(adapter.process.poll())

    def test_radare_deadline_kills_even_when_read_loop_swallows_exception(self):
        import time

        adapter = RadareAnalyzer()
        adapter.r2 = type("Pipe", (), {})()
        process = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(30)"])
        adapter.r2.process = process
        try:
            with self.assertRaises(TimeoutError):
                with adapter.deadline(0.05):
                    time.sleep(1)
            process.wait(timeout=2)
            self.assertIsNotNone(process.returncode)
        finally:
            process.kill()
            process.wait()
            adapter.r2 = None

    def test_radare_structured_xrefs_support_current_and_legacy_records(self):
        from unittest.mock import Mock

        adapter = RadareAnalyzer()
        functions = [
            {"name": "a", "address": "0x1000", "offset": 4096},
            {"name": "b", "address": "0x2000", "offset": 8192},
        ]
        adapter.r2 = Mock()
        adapter.r2.cmdj.side_effect = [
            [{"ref": 8192, "type": "CALL"}, {"ref": 4096, "type": "DATA"}],
            [],
        ]
        self.assertEqual(adapter.get_call_graph(functions), {"a": ["b"], "b": []})
        adapter._function_records = {
            "0x1000": {"callrefs": [{"addr": 8192}]},
            "0x2000": {"callrefs": []},
        }
        self.assertEqual(adapter.get_call_graph(functions), {"a": ["b"], "b": []})
        adapter._function_records = {}
        adapter.r2.cmdj.side_effect = [None]
        with self.assertRaisesRegex(RuntimeError, "Cross-references unavailable"):
            adapter.get_call_graph(functions)

    def test_radare_close_allows_r2pipe_to_remove_its_process(self):
        class Pipe:
            process = None

            def quit(self):
                del self.process

        adapter = RadareAnalyzer()
        adapter.r2 = Pipe()
        adapter.r2.process = object()
        adapter.close()
        self.assertIsNone(adapter.r2)


@unittest.skipUnless(
    os.getenv("CLAWMARK_TEST_GHIDRA") == "1",
    "Optional native integration; set CLAWMARK_TEST_GHIDRA=1",
)
class NativeGhidraTests(unittest.TestCase):
    def test_static_extraction_project_reuse_locking_and_crash_recovery(self):
        with tempfile.TemporaryDirectory(
            prefix="clawmark-native-contract-"
        ) as directory:
            root = Path(directory)
            source, binary = root / "fixture.c", root / "fixture"
            source.write_text(
                "#include <string.h>\n"
                "int copy_input(char *to, const char *from) { strcpy(to, from); return from[0]; }\n"
                "int main(int argc, char **argv) { char dst[8]; return argc > 1 ? copy_input(dst, argv[1]) : 0; }\n"
            )
            # Construct a trusted fixture; the resulting binary is never run.
            subprocess.run(
                [
                    "gcc",
                    "-O0",
                    "-fno-inline",
                    "-no-pie",
                    str(source),
                    "-o",
                    str(binary),
                ],
                check=True,
            )
            first = GhidraBackend(cache_dir=str(root / "cache"))
            second = GhidraBackend(cache_dir=str(root / "cache"))
            try:
                self.assertTrue(first.open_binary(str(binary)))
                functions = first.get_functions_list()
                target = next(
                    item for item in functions if item["original_name"] == "copy_input"
                )
                self.assertEqual(target["address"], hex(target["offset"]))
                self.assertTrue(target["ranges"])
                code = first.decompile_function(target["address"])
                self.assertIn("strcpy", code)
                self.assertIn("return", code)
                self.assertTrue(first.get_function_signature(target["address"]))
                evidence = first.get_function_evidence(target["address"])
                self.assertTrue(
                    any(
                        call.get("source_token") == "strcpy"
                        for call in evidence["calls"]
                    )
                )
                normalized = first.get_function_evidence(
                    target["address"], normalized=True
                )
                self.assertTrue(normalized["cfg"])
                self.assertTrue(normalized["operations"])
                self.assertEqual(first.decompile_function(target["address"]), code)
                self.assertEqual(first.get_binary_info(str(binary))["bits"], 64)
                self.assertIn(target["name"], first.get_call_graph(functions))
                marker = first.project_dir / "analysis-complete.json"
                before = marker.stat().st_mtime_ns
                self.assertTrue(json.loads(marker.read_text())["completed"])
                with self.assertRaisesRegex(RuntimeError, "already has a writer"):
                    second.open_binary(str(binary))
                second.close()
                first._terminate()  # Simulate a hard interruption after native analysis.
                first.close()
                self.assertTrue(second.open_binary(str(binary), deep=True))
                self.assertEqual(second.project_dir, first.project_dir)
                self.assertEqual(marker.stat().st_mtime_ns, before)
                self.assertEqual(second.decompile_function(target["address"]), code)
                self.assertTrue((second.project_dir / "recovered-types.h").is_file())
            finally:
                first.close()
                second.close()


if __name__ == "__main__":
    unittest.main()
