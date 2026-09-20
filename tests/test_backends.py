"""Backend and worker-boundary tests; opt into native tests with CLAWMARK_TEST_GHIDRA=1."""

import json
import hashlib
import os
from pathlib import Path
import re
import subprocess
import shutil
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from clawmark.backends.base import BinaryBackend, select_backend
from clawmark.backends.ghidra import GhidraBackend
from clawmark.backends.ghidra_worker import (
    GhidraSession,
    elf_loader_args,
    split_type_definitions,
)
from clawmark.backends.radare2 import RadareAnalyzer


class BackendTests(unittest.TestCase):
    def test_native_call_binding_requires_a_direct_target_and_keeps_receivers(self):
        from clawmark.backends.ghidra_evidence import source_call_tokens

        class CallToken:
            def __init__(self, operation):
                self.operation = operation

            def getPcodeOp(self):
                return self.operation

        code = "ns::step(1); object.step(2); object->step(3); ns::step(4); ns::step(5);"
        located, sites = [], {}
        for index, match in enumerate(re.finditer("step", code)):
            operation = Mock()
            operation.getOpcode.return_value = 2 if index == 3 else 1
            operation.getSeqnum.return_value.getTarget.return_value.getOffset.return_value = (
                0x10 + index
            )
            operation.getInput.return_value.getAddress.return_value.getOffset.return_value = 0x1000
            sites[hex(0x10 + index)] = {"target": "0x2000" if index == 4 else "0x1000"}
            located.append((CallToken(operation), "step", match.start(), match.end()))
        with patch.dict(
            sys.modules,
            {
                "ghidra.app.decompiler": SimpleNamespace(ClangFuncNameToken=CallToken),
                "ghidra.program.model.pcode": SimpleNamespace(
                    PcodeOp=SimpleNamespace(CALL=1, CALLIND=2)
                ),
            },
        ):
            bindings = source_call_tokens(located, code, sites)
        self.assertEqual(len(bindings), 1)
        self.assertEqual(bindings[0]["source"], "ns::step")
        self.assertEqual(bindings[0]["spans"], [[0, len("ns::step")]])
        self.assertEqual(bindings[0]["target"], "0x1000")

    def test_elf_import_policy_preserves_other_native_loader_defaults(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "input"
            source.write_bytes(b"MZ\0\0")
            # A PE must not even need Java's ELF parser.
            self.assertEqual(elf_loader_args(str(source)), {})
            source.write_bytes(b"\x7fELF" + b"\0" * 60)
            for shared, base, expected in (
                (True, 0, {"-loader-imagebase": "0"}),
                (True, 0x10000, {}),
                (False, 0, {}),
                (False, 0x400000, {}),
            ):
                with self.subTest(shared=shared, base=base):
                    provider = Mock()
                    header = Mock()
                    header.isSharedObject.return_value = shared
                    header.findImageBase.return_value = base
                    with patch.dict(
                        sys.modules,
                        {
                            "ghidra.app.util.bin": SimpleNamespace(
                                RandomAccessByteProvider=Mock(return_value=provider)
                            ),
                            "ghidra.app.util.bin.format.elf": SimpleNamespace(
                                ElfHeader=Mock(return_value=header)
                            ),
                            "ghidra.app.util.opinion": SimpleNamespace(
                                Loader=SimpleNamespace(
                                    COMMAND_LINE_ARG_PREFIX="-loader"
                                )
                            ),
                            "java.io": SimpleNamespace(File=lambda path: path),
                        },
                    ):
                        self.assertEqual(elf_loader_args(str(source)), expected)
                        provider.close.assert_called_once()

    def test_invalid_elf_import_does_not_fall_back_to_a_guessed_base(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "input"
            source.write_bytes(b"\x7fELF")
            provider = Mock()
            with patch.dict(
                sys.modules,
                {
                    "ghidra.app.util.bin": SimpleNamespace(
                        RandomAccessByteProvider=Mock(return_value=provider)
                    ),
                    "ghidra.app.util.bin.format.elf": SimpleNamespace(
                        ElfHeader=Mock(side_effect=ValueError("truncated ELF"))
                    ),
                    "ghidra.app.util.opinion": SimpleNamespace(
                        Loader=SimpleNamespace(COMMAND_LINE_ARG_PREFIX="-loader")
                    ),
                    "java.io": SimpleNamespace(File=lambda path: path),
                },
            ):
                with self.assertRaisesRegex(ValueError, "truncated ELF"):
                    elf_loader_args(str(source))
                provider.close.assert_called_once()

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
    def test_undefined_native_byte_table_exports_with_unknown_extent(self):
        from clawmark.reconstruction.symbols import apply_native_source_tokens
        from clawmark.reconstruction.writer import (
            ProjectWriter,
            canonicalize_function_definition,
            clean_decompiler_output,
            generate_intrinsics_header,
        )
        from clawmark.validation.target import compiler_flags, find_clang

        if not find_clang():
            self.skipTest("Clang is required for target C validation")
        with tempfile.TemporaryDirectory(prefix="clawmark-native-bytes-") as directory:
            root = Path(directory)
            source, binary = root / "fixture.c", root / "fixture.so"
            source.write_text(
                # A native data label with no recorded object size reproduces
                # the byte lvalue omitted by Ghidra's defined-data iterator.
                '__asm__(".pushsection .data\\n'
                ".globl native_byte_table\\n.hidden native_byte_table\\n"
                'native_byte_table: .byte 0x80, 0x81, 0x82, 0x83\\n.popsection\\n");\n'
                'extern unsigned char native_byte_table[] __attribute__((visibility("hidden")));\n'
                "unsigned int read_native_byte(long index) {\n"
                "  return native_byte_table[index];\n}\n"
            )
            subprocess.run(
                [
                    "gcc",
                    "-O2",
                    "-shared",
                    "-fPIC",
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
                    if item["original_name"] == "read_native_byte"
                )
                code = backend.decompile_function(function["address"])
                evidence = backend.get_function_evidence(function["address"])
                info = backend.get_binary_info(str(binary))
            finally:
                backend.close()
            objects = evidence["source_objects"]
            self.assertTrue(objects, code)
            self.assertTrue(all(item["extent"] is None for item in objects))
            normalized = canonicalize_function_definition(
                clean_decompiler_output(apply_native_source_tokens(code, evidence)),
                "read_native_byte",
            )
            writer = ProjectWriter(str(root), info)
            (root / "types.h").write_text(
                writer._generate_types_header(
                    [], [item["declaration"] for item in objects]
                )
            )
            (root / "decompiler_intrinsics.h").write_text(generate_intrinsics_header())
            (root / "check.c").write_text('#include "types.h"\n' + normalized)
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

    @unittest.skipUnless(shutil.which("g++"), "C++ fixture compiler is required")
    def test_pie_exception_functions_keep_linked_addresses(self):
        with tempfile.TemporaryDirectory(prefix="clawmark-native-pie-") as directory:
            root = Path(directory)
            source, binary = root / "fixture.cpp", root / "fixture"
            source.write_text(
                'extern "C" __attribute__((noinline)) int checked(int value) {\n'
                "  if (value < 0) throw value; return value + 1;\n}\n"
                'extern "C" __attribute__((noinline)) int guarded(int value) {\n'
                "  try { return checked(value); } catch (int error) { return error; }\n}\n"
                "int main(int argc, char **) { return guarded(argc); }\n"
            )
            subprocess.run(
                ["g++", "-O2", "-fPIE", "-pie", str(source), "-o", str(binary)],
                check=True,
                capture_output=True,
            )
            symbols = subprocess.run(
                ["nm", "--defined-only", str(binary)],
                check=True,
                capture_output=True,
                text=True,
            ).stdout
            expected = {
                name: hex(int(address, 16))
                for address, kind, name in (
                    line.split() for line in symbols.splitlines()
                )
                if name in ("checked", "guarded", "main")
            }
            self.assertEqual(len(expected), 3)
            backend = GhidraBackend(cache_dir=str(root / "cache"))
            try:
                backend.open_binary(str(binary))
                self.assertEqual(
                    backend.get_binary_info(str(binary))["image_base"], "0x0"
                )
                functions = {
                    item["original_name"]: item for item in backend.get_functions_list()
                }
                for name, address in expected.items():
                    self.assertEqual(functions[name]["address"], address)
                    code = backend.decompile_function(address)
                    self.assertIn("return", code)
                    self.assertNotIn("BADSPACEBASE", code)
            finally:
                backend.close()

    @unittest.skipUnless(shutil.which("g++"), "C++ fixture compiler is required")
    def test_cpp_template_method_exports_as_parseable_c(self):
        from clawmark.reconstruction.symbols import (
            apply_native_source_tokens,
            native_import_call_targets,
            prepare_import_symbols,
        )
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
                "namespace overloads { int step(int); long step(long); }\n"
                'extern "C" long call_both(int first, long second) {\n'
                "  return overloads::step(first) + overloads::step(second);\n}\n"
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
                caller = next(
                    item
                    for item in backend.get_functions_list()
                    if item["original_name"] == "call_both"
                )
                calls_code = backend.decompile_function(caller["address"])
                calls_evidence = backend.get_function_evidence(caller["address"])
                _, prepared = prepare_import_symbols(
                    backend.get_imports(), backend.get_functions_list()
                )
                targets = native_import_call_targets(prepared)
                bindings = [
                    item
                    for item in calls_evidence["source_calls"]
                    if item["source"] == "overloads::step"
                ]
                self.assertEqual(len(bindings), 2)
                self.assertEqual(len({item["target"] for item in bindings}), 2)
                bound = apply_native_source_tokens(calls_code, calls_evidence, targets)
                self.assertNotIn("overloads::step", bound)
                for item in bindings:
                    self.assertIn(targets[item["target"]], bound)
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
