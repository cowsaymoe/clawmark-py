"""Backend and worker-boundary tests; opt into native tests with CLAWMARK_TEST_GHIDRA=1."""

import json
import hashlib
import os
from pathlib import Path
import subprocess
import shutil
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from clawmark.backends.base import BinaryBackend, select_backend
from clawmark.backends.ghidra import GhidraBackend
from clawmark.backends.ghidra_worker import GhidraSession, split_type_definitions
from clawmark.backends.radare2 import RadareAnalyzer


class BackendTests(unittest.TestCase):
    def test_native_type_split_preserves_directives_and_trailing_annotations(self):
        text = (
            "#define FIRST 1\n"
            "/* a comment with misleading syntax: { ; */\n"
            "typedef struct record { const char *text; } record;\n"
            "#define LAST \\\n (FIRST + 1)\n"
            "/* final native annotation */"
        )
        declarations = split_type_definitions(text)
        self.assertEqual(declarations[0], "#define FIRST 1")
        self.assertEqual(declarations[-2], "#define LAST \\\n (FIRST + 1)")
        self.assertEqual(declarations[-1], "/* final native annotation */")
        self.assertTrue(declarations[1].endswith("} record;"))

    def test_high_addresses_keep_calls_and_metadata_in_one_address_space(self):
        base = 0x8000000000000000
        space = object()

        def address(offset):
            return Mock(
                getOffset=Mock(return_value=base + offset - (1 << 64)),
                getAddressSpace=Mock(return_value=space),
            )

        def function(name, offset):
            value = Mock()
            value.getName.return_value = name
            value.getEntryPoint.return_value = address(offset)
            value.getSymbol.return_value.getSource.return_value = "USER_DEFINED"
            value.getBody.return_value.getNumAddresses.return_value = 16
            value.getBody.return_value.getAddressRanges.return_value = [
                Mock(
                    getMinAddress=Mock(return_value=address(offset)),
                    getMaxAddress=Mock(return_value=address(offset + 15)),
                )
            ]
            value.isThunk.return_value = False
            value.getCalledFunctions.return_value = []
            return value

        caller, callee = function("caller", 0x1000), function("callee", 0x2000)
        caller.getCalledFunctions.return_value = [callee]
        program = Mock()
        program.getAddressFactory.return_value.getDefaultAddressSpace.return_value = (
            space
        )
        manager = program.getFunctionManager.return_value
        manager.getFunctions.return_value = [caller, callee]
        manager.getExternalFunctions.return_value = []
        program.getBookmarkManager.return_value.getBookmarks.return_value = []
        symbols = program.getSymbolTable.return_value
        symbols.getSymbols.return_value = []
        symbols.getAllSymbols.return_value = [
            Mock(
                getName=Mock(return_value="caller"),
                getAddress=Mock(return_value=address(0x1000)),
                isExternalEntryPoint=Mock(return_value=True),
            )
        ]
        symbols.getExternalEntryPointIterator.return_value = [address(0x1000)]
        block = Mock()
        block.getStart.return_value = address(0)
        block.getSize.return_value = 0x10000
        block.isExecute.return_value = False
        block.isInitialized.return_value = True
        program.getMemory.return_value.getBlocks.return_value = [block]
        program.getMemory.return_value.getBlock.return_value = block
        data = []
        for offset, is_string in ((0x3000, True), (0x4000, False)):
            value = Mock(is_string=is_string)
            value.getAddress.return_value = address(offset)
            value.getPrimarySymbol.return_value.getName.return_value = (
                f"data_{offset:x}"
            )
            value.getLength.return_value = 4
            data.append(value)
        program.getListing.return_value.getDefinedData.return_value = data
        program.getLanguage.return_value.getLanguageDescription.return_value.getSize.return_value = 64
        organization = (
            program.getDataTypeManager.return_value.getDataOrganization.return_value
        )
        organization.getPointerSize.return_value = 8
        organization.getLongSize.return_value = 8
        organization.getIntegerSize.return_value = 4
        program.getImageBase.return_value = address(0)
        strings = Mock()
        strings.isString.side_effect = lambda value: value.is_string
        strings.getStringDataInstance.return_value.getStringValue.return_value = "text"
        session = GhidraSession()
        session.program = program
        with (
            patch.dict(
                sys.modules,
                {
                    "ghidra.program.model.data": SimpleNamespace(
                        StringDataInstance=strings
                    ),
                    "ghidra.program.model.symbol": SimpleNamespace(
                        SourceType=SimpleNamespace(DEFAULT="DEFAULT")
                    ),
                    "ghidra.util.task": SimpleNamespace(
                        TaskMonitor=SimpleNamespace(DUMMY=None)
                    ),
                },
            ),
            patch.object(session, "recovered_types", return_value=[]),
            patch("clawmark.backends.ghidra_worker.type_layouts", return_value={}),
        ):
            facts = session.metadata()
        self.assertEqual(facts["call_graph"], {"caller": ["callee"], "callee": []})
        self.assertEqual(facts["functions"][0]["offset"], base + 0x1000)
        self.assertEqual(facts["functions"][0]["ranges"][0]["end"], hex(base + 0x1010))
        self.assertEqual(facts["exports"][0]["vaddr"], base + 0x1000)
        self.assertEqual(facts["sections"][0]["vaddr"], base)
        self.assertEqual(facts["strings"][0]["vaddr"], base + 0x3000)
        self.assertEqual(facts["data_symbols"][0]["vaddr"], base + 0x4000)
        self.assertEqual(facts["binary_info"]["image_base"], hex(base))
        self.assertEqual(facts["binary_info"]["entry_point"], hex(base + 0x1000))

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
    @unittest.skipUnless(shutil.which("g++"), "C++ fixture compiler is required")
    def test_cpp_template_method_exports_as_parseable_c(self):
        from clawmark.reconstruction.writer import (
            ProjectWriter,
            canonicalize_function_definition,
            clean_decompiler_output,
            generate_intrinsics_header,
        )
        from clawmark.validation.target import (
            compiler_flags,
            find_clang,
            rewrite_type_names,
            type_namespace,
        )

        if not find_clang():
            self.skipTest("Clang is required for target C validation")
        with tempfile.TemporaryDirectory(prefix="clawmark-native-cpp-") as directory:
            root = Path(directory)
            source, binary = root / "fixture.cpp", root / "fixture.so"
            source.write_text(
                "namespace sample { template<class T> struct box { T value; "
                "__attribute__((noinline)) T read(T delta) { return value + delta; } }; "
                "box<int> stored{7}; }\n"
                'extern "C" int exported(int value) { return sample::stored.read(value); }\n'
            )
            subprocess.run(
                [
                    "g++",
                    "-shared",
                    "-fPIC",
                    "-g",
                    "-O0",
                    str(source),
                    "-o",
                    str(binary),
                ],
                check=True,
                capture_output=True,
            )
            backend = GhidraBackend(cache_dir=str(root / "cache"))
            try:
                backend.open_binary(str(binary))
                function = next(
                    item
                    for item in backend.get_functions_list()
                    if item["original_name"] == "read"
                    and "box<int>" in item["provenance"]["namespace"]
                )
                code = backend.decompile_function(function["address"])
                evidence = backend.get_function_evidence(function["address"])
                self.assertEqual(
                    evidence["source_sha256"], hashlib.sha256(code.encode()).hexdigest()
                )
                definitions, mapping = type_namespace(
                    backend.get_detected_types(), [], backend.get_type_layouts()
                )
                info = backend.get_binary_info(str(binary))
            finally:
                backend.close()
            normalized = canonicalize_function_definition(
                rewrite_type_names(clean_decompiler_output(code), mapping),
                "fixture_read",
            )
            writer = ProjectWriter(str(root), info)
            (root / "types.h").write_text(
                writer._generate_types_header([], definitions)
            )
            (root / "decompiler_intrinsics.h").write_text(generate_intrinsics_header())
            (root / "check.c").write_text(
                '#include "types.h"\n'
                + writer._extract_prototype(normalized, "fixture_read")
                + ";\n"
                + normalized
            )
            checked = subprocess.run(
                [
                    find_clang(),
                    *compiler_flags(info, clang=True),
                    str(root / "check.c"),
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(checked.returncode, 0, checked.stderr)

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
            for cache_name, temporary_name in (
                ("cache", "tmp"),
                (".clawmark-cache", "tmp"),
                (".workspace/cache", ".tmp"),
                ("cache+data", "tmp"),
            ):
                temporary = root / temporary_name
                temporary.mkdir(exist_ok=True)
                with (
                    self.subTest(cache=cache_name, tmpdir=temporary_name),
                    patch.dict(os.environ, {"TMPDIR": str(temporary)}),
                ):
                    self.check_static_project(binary, root / cache_name)

    def check_static_project(self, binary: Path, cache: Path):
        first = GhidraBackend(cache_dir=str(cache))
        second = GhidraBackend(cache_dir=str(cache))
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
                any(call.get("source_token") == "strcpy" for call in evidence["calls"])
            )
            normalized = first.get_function_evidence(target["address"], normalized=True)
            self.assertTrue(normalized["cfg"])
            self.assertTrue(normalized["operations"])
            self.assertEqual(first.decompile_function(target["address"]), code)
            self.assertEqual(first.get_binary_info(str(binary))["bits"], 64)
            self.assertIn(target["name"], first.get_call_graph(functions))
            marker = first.project_dir / "analysis-complete.json"
            before = marker.stat().st_mtime_ns
            self.assertTrue(json.loads(marker.read_text())["completed"])
            self.assertTrue((first.project_dir / "program.gpr").is_file())
            self.assertTrue((first.project_dir / "program.rep").is_dir())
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
            second.close()
            self.assertTrue((second.project_dir / "program.gpr").is_file())
            self.assertTrue((second.project_dir / "program.rep").is_dir())
        finally:
            first.close()
            second.close()


if __name__ == "__main__":
    unittest.main()
