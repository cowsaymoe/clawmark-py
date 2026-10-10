"""Native role/type recovery, with compile-only checks and no model requests."""

import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from clawmark.reconstruction.recovery import (
    global_type_declaration,
    global_view_declarations,
    recover_native_references,
    startup_roles,
)
from clawmark.reconstruction.symbols import apply_native_source_tokens
from clawmark.reconstruction.writer import ProjectWriter, Reconstructor, RenameMap
from clawmark.validation.source_evidence import mark_function_validity
from clawmark.validation.target import find_clang
from clawmark.validation.compiler import validate_project
from tests.support import FakeBackend


class NativeSignatureTests(unittest.TestCase):
    def test_stack_reference_requires_native_input_identity_and_pointer_width(self):
        from clawmark.backends.ghidra_evidence import source_register_tokens

        class VariableToken:
            def __init__(self, node):
                self.node = node

            def getVarnode(self):
                return self.node

        program = Mock()
        stack = program.getCompilerSpec.return_value.getStackPointer.return_value
        stack.getName.return_value = "sp"
        stack.getAddress.return_value = "register:8"
        program.getDataTypeManager.return_value.getDataOrganization.return_value.getPointerSize.return_value = 8
        for address, width, is_input, accepted in (
            ("register:8", 8, True, True),
            ("register:16", 8, True, False),
            ("register:8", 4, True, False),
            ("register:8", 8, False, False),
        ):
            with self.subTest(address=address, width=width, is_input=is_input):
                node = Mock()
                node.getAddress.return_value = address
                node.getSize.return_value = width
                node.isInput.return_value = is_input
                spelling = "register0x00000008"
                source = "long f(void) { return (long)" + spelling + "; }"
                start = source.index(spelling)
                with patch.dict(
                    sys.modules,
                    {
                        "ghidra.app.decompiler": SimpleNamespace(
                            ClangVariableToken=VariableToken
                        )
                    },
                ):
                    records = source_register_tokens(
                        program,
                        [(VariableToken(node), spelling, start, start + len(spelling))],
                    )
                self.assertEqual(bool(records), accepted)
                result = apply_native_source_tokens(
                    source,
                    {
                        "source_sha256": hashlib.sha256(source.encode()).hexdigest(),
                        "source_registers": records,
                    },
                )
                self.assertEqual("__frame_base" in result, accepted)

    def test_tail_return_requires_every_exit_and_preserves_explicit_signatures(self):
        from clawmark.backends.ghidra_recovery import recover_tail_returns

        unknown, pointer = Mock(), Mock()
        pointer.getPathName.return_value = "/void *"
        pointer.isEquivalent.side_effect = lambda other: other is pointer
        for case in (
            "tail",
            "return",
            "computed",
            "fallthrough",
            "user",
            "void",
            "noreturn",
        ):
            with self.subTest(case=case):
                function, target, program = Mock(), Mock(), Mock()
                function.getEntryPoint.return_value.getOffset.return_value = 0x1000
                function.isThunk.return_value = False
                function.hasNoReturn.return_value = False
                function.getSignatureSource.return_value = (
                    "USER" if case == "user" else "DEFAULT"
                )
                function.getReturnType.return_value = (
                    pointer if case == "void" else unknown
                )
                target.isThunk.return_value = False
                target.hasNoReturn.return_value = case == "noreturn"
                target.getReturnType.return_value = pointer
                function.getCallingConvention.return_value.getName.return_value = (
                    "cdecl"
                )
                target.getCallingConvention.return_value.getName.return_value = "cdecl"
                destination = Mock(getOffset=Mock(return_value=0x2000))
                instruction = Mock()
                flow = instruction.getFlowType.return_value
                flow.isCall.return_value = True
                flow.isTerminal.return_value = True
                flow.isComputed.return_value = case == "computed"
                instruction.getFallThrough.return_value = (
                    object() if case == "fallthrough" else None
                )
                instruction.getFlows.return_value = (
                    [] if case == "return" else [destination]
                )
                function.getBody.return_value.contains.return_value = False
                program.getFunctionManager.return_value.getFunctions.return_value = [
                    function
                ]
                program.getFunctionManager.return_value.getFunctionAt.return_value = (
                    target
                )
                program.getListing.return_value.getInstructions.return_value = [
                    instruction
                ]
                with patch.dict(
                    sys.modules,
                    {
                        "ghidra.program.model.data": SimpleNamespace(
                            Undefined=SimpleNamespace(
                                isUndefined=lambda datatype: datatype is unknown
                            ),
                            VoidDataType=type("VoidDataType", (), {}),
                        ),
                        "ghidra.program.model.symbol": SimpleNamespace(
                            SourceType=SimpleNamespace(
                                DEFAULT="DEFAULT", ANALYSIS="ANALYSIS"
                            )
                        ),
                    },
                ):
                    recovered = recover_tail_returns(program, Mock())
                if case == "tail":
                    function.setReturnType.assert_called_once_with(pointer, "ANALYSIS")
                    self.assertEqual(recovered[0]["tail_targets"], ["0x2000"])
                else:
                    function.setReturnType.assert_not_called()
                    self.assertEqual(recovered, [])

    def test_callback_declaration_requires_consistent_complete_call_evidence(self):
        from clawmark.backends.ghidra_evidence import callback_variable_types

        class Pointer:
            def getDataType(self):
                return None

        variable = Mock(getDataType=Mock(return_value=Pointer()))
        operations = [Mock(), Mock()]
        for operation in operations:
            operation.getOpcode.return_value = 1
            operation.getInput.return_value.getHigh.return_value = variable
        high = Mock(getPcodeOps=Mock(return_value=operations))
        with patch.dict(
            sys.modules,
            {
                "ghidra.program.model.data": SimpleNamespace(
                    Pointer=Pointer,
                    Undefined=Mock(),
                    VoidDataType=type("VoidDataType", (), {}),
                ),
                "ghidra.program.model.pcode": SimpleNamespace(
                    PcodeOp=SimpleNamespace(CALLIND=1, COPY=2, CAST=3)
                ),
            },
        ):
            for aliases, expected in (
                (["one", "one"], {"alias": "one"}),
                (["one", "two"], None),
            ):
                with patch(
                    "clawmark.backends.ghidra_evidence.callback_type",
                    side_effect=[{"alias": value} for value in aliases],
                ):
                    self.assertEqual(callback_variable_types(high)[variable], expected)
            with (
                patch("clawmark.backends.ghidra_evidence.MAX_OPERATIONS", 1),
                patch(
                    "clawmark.backends.ghidra_evidence.callback_type",
                    return_value={"alias": "one"},
                ),
            ):
                self.assertEqual(callback_variable_types(high), {})


def startup_fixture():
    source = "void entry(void) { __libc_start_main(FUN_00002000, 0, 0); }"
    start = source.index("__libc_start_main")
    functions = [
        {
            "name": "entry",
            "original_name": "entry",
            "address": "0x1000",
            "size": len(source),
            "provenance": {"calling_convention": "processEntry"},
        },
        {
            "name": "fcn.00002000",
            "original_name": "FUN_00002000",
            "address": "0x2000",
            "size": 48,
        },
    ]
    evidence = {
        "source_sha256": hashlib.sha256(source.encode()).hexdigest(),
        "calls": [
            {
                "site": "0x1010",
                "target": "0x8000",
                "resolved_name": "__libc_start_main",
                "external": True,
                "certainty": "confirmed",
                "high_pcode_present": True,
            }
        ],
        "source_calls": [
            {
                "source": "__libc_start_main",
                "site": "0x1010",
                "target": "0x8000",
                "spans": [[start, start + len("__libc_start_main")]],
            }
        ],
        "references": [{"address": "0x2000"}],
    }
    return {
        "binary_info": {"format": "ELF", "entry_point": "0x1000"},
        "functions": functions,
        "bodies": {
            "entry": {
                "code": source,
                "address": "0x1000",
                "info": functions[0],
                "evidence": evidence,
            },
            "fcn.00002000": {
                "code": "int FUN_00002000(int param_1, long param_2) { return param_1; }",
                "address": "0x2000",
                "info": functions[1],
            },
        },
    }


class StartupRecoveryTests(unittest.TestCase):
    def test_header_entry_recovers_main_without_process_entry_convention(self):
        extracted = startup_fixture()
        extracted["binary_info"].update(
            architecture="AARCH64", entry_point_origin="elf_header"
        )
        extracted["bodies"]["entry"]["info"]["provenance"]["calling_convention"] = (
            "unknown"
        )
        roles = startup_roles(extracted)
        self.assertEqual(roles["fcn.00002000"]["address"], "0x2000")
        self.assertEqual(roles["fcn.00002000"]["origin"], "native_startup_argument")

    def test_main_stays_in_main_c_when_its_component_needs_multiple_files(self):
        bodies = {
            f"fcn.{index:08x}": {
                "address": hex(index),
                "code": f"void f{index}(void) {{}}",
            }
            for index in range(250)
        }
        ordered = list(bodies)
        graph = {
            name: [ordered[index - 1]] for index, name in enumerate(ordered) if index
        }
        names = RenameMap()
        names.add_function_rename(ordered[-1], "main")
        groups = ProjectWriter("unused", {}).compute_groups(bodies, graph, names)
        self.assertIn(ordered[-1], groups["main.c"])
        self.assertTrue(all(len(group) <= 100 for group in groups.values()))
        self.assertEqual(
            sorted(name for group in groups.values() for name in group), sorted(bodies)
        )

    def test_native_startup_argument_recovers_one_role_and_protects_name(self):
        extracted = startup_fixture()
        roles = startup_roles(extracted)
        self.assertEqual(set(roles), {"fcn.00002000"})
        self.assertEqual(roles["fcn.00002000"]["role"], "main")
        self.assertEqual(roles["fcn.00002000"]["call_site"], "0x1010")
        names = RenameMap()
        names.add_function_rename("fcn.00002000", "main")
        self.assertFalse(names.should_rename_function("fcn.00002000"))

    def test_text_without_native_startup_proof_does_not_create_main(self):
        for change in (
            "digest",
            "reference",
            "internal_call",
            "no_pcode",
            "ordinary_caller",
            "other_format",
            "wrong_target",
            "ambiguous_symbol",
        ):
            with self.subTest(change=change):
                extracted = startup_fixture()
                body = extracted["bodies"]["entry"]
                evidence = body["evidence"]
                if change == "digest":
                    body["code"] += " /* edited */"
                elif change == "reference":
                    evidence["references"] = []
                elif change == "internal_call":
                    evidence["calls"][0]["external"] = False
                elif change == "no_pcode":
                    evidence["calls"][0]["high_pcode_present"] = False
                elif change == "ordinary_caller":
                    body["info"]["provenance"] = {}
                    extracted["binary_info"]["entry_point"] = "0x9000"
                elif change == "other_format":
                    extracted["binary_info"]["format"] = "PE"
                elif change == "wrong_target":
                    evidence["source_calls"][0]["target"] = "0x9999"
                else:
                    extracted["functions"].append(
                        {**extracted["functions"][1], "address": "0x3000"}
                    )
                self.assertEqual(startup_roles(extracted), {})

    def test_literal_call_and_competing_startups_are_not_guessed(self):
        extracted = startup_fixture()
        entry = extracted["bodies"]["entry"]
        entry["code"] = '"' + entry["code"] + '"'
        entry["evidence"]["source_sha256"] = hashlib.sha256(
            entry["code"].encode()
        ).hexdigest()
        for span in entry["evidence"]["source_calls"][0]["spans"]:
            span[0] += 1
            span[1] += 1
        self.assertEqual(startup_roles(extracted), {})

        extracted = startup_fixture()
        other = copy.deepcopy(extracted["bodies"]["entry"])
        other["code"] = other["code"].replace("FUN_00002000", "FUN_00003000")
        other["address"] = "0x1800"
        other["evidence"]["source_sha256"] = hashlib.sha256(
            other["code"].encode()
        ).hexdigest()
        other["evidence"]["references"] = [{"address": "0x3000"}]
        extracted["bodies"]["entry2"] = other
        extracted["functions"].append(
            {
                "name": "fcn.00003000",
                "original_name": "FUN_00003000",
                "address": "0x3000",
            }
        )
        extracted["bodies"]["fcn.00003000"] = {
            "code": "int FUN_00003000(void) { return 0; }",
            "address": "0x3000",
        }
        self.assertEqual(startup_roles(extracted), {})

    def test_pipeline_emits_recovered_main_without_model_or_abi_guess(self):
        extracted = startup_fixture()

        class StartupBackend(FakeBackend):
            def __init__(self):
                super().__init__(
                    {
                        body["address"]: body["code"]
                        for body in extracted["bodies"].values()
                    }
                )

            def get_binary_info(self, source):
                return {**super().get_binary_info(source), **extracted["binary_info"]}

            def get_functions_list(self):
                return extracted["functions"]

            def get_type_layouts(self):
                return {}

            def get_function_evidence(self, address, *, normalized=False):
                return (
                    extracted["bodies"]["entry"].get("evidence", {})
                    if address == "0x1000"
                    else {}
                )

        with (
            tempfile.TemporaryDirectory() as directory,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            root = Path(directory)
            binary, output = root / "fixture.bin", root / "out"
            binary.write_bytes(b"static fixture")
            owner = Reconstructor(StartupBackend(), None)
            self.assertTrue(
                owner.run(
                    str(binary),
                    str(output),
                    cache_dir=str(root / "cache"),
                    max_llm_calls=0,
                )
            )
            manifest = json.loads((output / "MANIFEST.json").read_text())
            main = next(
                item for item in manifest["functions"] if item["address"] == "0x2000"
            )
            self.assertEqual(main["emitted_name"], "main")
            self.assertFalse(main["renamed_by_ai"])
            self.assertEqual(main["native_role"]["origin"], "native_startup_argument")
            source = (output / main["source_file"]).read_text()
            self.assertIn("int main(int param_1, long param_2)", source)
            self.assertIn(
                "__libc_start_main(main,",
                "\n".join(path.read_text() for path in output.rglob("*.c")),
            )
            self.assertEqual(
                json.loads((output / "RECONSTRUCTION_METRICS.json").read_text())[
                    "attempts"
                ],
                0,
            )


class NativeReferenceTests(unittest.TestCase):
    @staticmethod
    def fixture():
        source = "void use(void *p) { release(p, sample::box<int>::~box); }"
        start = source.index("~box")
        evidence = {
            "source_sha256": hashlib.sha256(source.encode()).hexdigest(),
            "source_objects": [
                {
                    "source": "~box",
                    "alias": "native_bytes",
                    "address": "0x2000",
                    "declaration": "extern unsigned char native_bytes[];",
                    "extent": None,
                    "spans": [[start, start + len("~box")]],
                }
            ],
        }
        return {
            "functions": [
                {
                    "address": "0x2000",
                    "is_import": True,
                    "thunk_target": {"external": True, "c_name": "destroy_box"},
                }
            ],
            "bodies": {"use": {"code": source, "evidence": evidence}},
        }

    def test_qualified_destructor_uses_native_function_address_and_compiles(self):
        extracted = self.fixture()
        original = extracted["bodies"]["use"]["evidence"]
        before = copy.deepcopy(original)
        recover_native_references(extracted)
        body = extracted["bodies"]["use"]
        self.assertEqual(body["evidence"]["source_objects"], [])
        reference = body["evidence"]["source_functions"][0]
        self.assertEqual(reference["source"], "sample::box<int>::~box")
        self.assertEqual(reference["origin"], "native_import_reference")
        code = apply_native_source_tokens(body["code"], body["evidence"])
        self.assertEqual(code, "void use(void *p) { release(p, destroy_box); }")
        self.assertEqual(original, before)
        self.assertIsNot(body["evidence"], original)
        self.assertIn("sample::box<int>::~box", body["code"])
        clang = find_clang()
        if not clang:
            self.skipTest("Clang is required for target C validation")
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "reference.c"
            source.write_text(
                "extern void destroy_box(void *);\n"
                "extern void release(void *, void (*)(void *));\n" + code
            )
            result = subprocess.run(
                [clang, "-std=gnu17", "-Werror", "-fsyntax-only", str(source)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_import_and_function_reference_bindings_require_agreeing_edits(self):
        qualified = "sample::box<int>::~box"
        for source, target, agrees in (
            (qualified, "destroy_box", True),
            (qualified, "different_destructor", False),
            ("~box", "destroy_box", False),
        ):
            with self.subTest(source=source, target=target):
                extracted = self.fixture()
                body = extracted["bodies"]["use"]
                start = body["code"].index(source)
                body["evidence"]["source_function_references"] = [
                    {
                        "source": source,
                        "spans": [[start, start + len(source)]],
                        "target": "0x2000",
                    }
                ]
                original = copy.deepcopy(body)
                recover_native_references(extracted)
                if agrees:
                    self.assertEqual(
                        apply_native_source_tokens(
                            body["code"], body["evidence"], {"0x2000": target}
                        ),
                        "void use(void *p) { release(p, destroy_box); }",
                    )
                else:
                    with self.assertRaisesRegex(ValueError, "Overlapping"):
                        apply_native_source_tokens(
                            body["code"], body["evidence"], {"0x2000": target}
                        )
                self.assertEqual(body["code"], original["code"])
                self.assertEqual(
                    body["evidence"]["source_function_references"],
                    original["evidence"]["source_function_references"],
                )

    def test_function_reference_requires_matching_address_and_valid_source(self):
        for failure in ("address", "overload", "digest", "span"):
            with self.subTest(failure=failure):
                extracted = self.fixture()
                body = extracted["bodies"]["use"]
                if failure == "address":
                    extracted["functions"][0]["address"] = "0x3000"
                elif failure == "overload":
                    extracted["functions"][0]["thunk_target"]["unresolved_overload"] = (
                        True
                    )
                elif failure == "digest":
                    body["code"] += " "
                else:
                    body["evidence"]["source_objects"][0]["spans"][0][0] += 1
                if failure in ("digest", "span"):
                    with self.assertRaisesRegex(ValueError, "does not match"):
                        recover_native_references(extracted)
                else:
                    recover_native_references(extracted)
                    self.assertEqual(body["evidence"]["source_functions"], [])

    def test_plain_c_import_reference_keeps_its_existing_name(self):
        from clawmark.reconstruction.symbols import native_import_call_targets

        function = {
            "address": "0x2000",
            "is_import": True,
            "provenance": {"namespace": "<EXTERNAL>"},
            "thunk_target": {"name": "GENERAL_NAME_free", "external": True},
        }
        self.assertEqual(
            native_import_call_targets([function]), {"0x2000": "GENERAL_NAME_free"}
        )
        function["provenance"]["namespace"] = "<EXTERNAL>::library"
        self.assertEqual(native_import_call_targets([function]), {})
        function["provenance"]["namespace"] = "<EXTERNAL>"
        function["thunk_target"]["name"] = "if"
        self.assertEqual(native_import_call_targets([function]), {})

    def test_qualified_byte_lvalue_keeps_its_extent_and_literal(self):
        source = 'void f(void) { puts("sample::stored"); consume(&sample::stored); }'
        start = source.rindex("stored")
        extracted = {
            "functions": [],
            "bodies": {
                "f": {
                    "code": source,
                    "evidence": {
                        "source_sha256": hashlib.sha256(source.encode()).hexdigest(),
                        "source_objects": [
                            {
                                "source": "stored",
                                "alias": "bytes_at_2000",
                                "address": "0x2000",
                                "declaration": "extern unsigned char bytes_at_2000[];",
                                "extent": None,
                                "spans": [[start, start + len("stored")]],
                            }
                        ],
                    },
                }
            },
        }
        recover_native_references(extracted)
        evidence = extracted["bodies"]["f"]["evidence"]
        self.assertIsNone(evidence["source_objects"][0]["extent"])
        self.assertEqual(
            apply_native_source_tokens(source, evidence),
            'void f(void) { puts("sample::stored"); consume(&(bytes_at_2000[0])); }',
        )


class GlobalViewTests(unittest.TestCase):
    @staticmethod
    def record(address="0x2000", alias="view", **kwargs):
        return {
            "address": address,
            "alias": alias,
            "type_alias": "pointer_type",
            "size": 8,
            "readonly": False,
            **kwargs,
        }

    def test_typed_views_preserve_shared_storage_offsets_and_lvalues(self):
        records = [self.record(), self.record("0x2008", "offset_view", readonly=True)]
        body = {"test": {"evidence": {"source_globals": records}}}
        objects = [
            {
                "name": "raw",
                "c_name": "raw",
                "address": "0x2000",
                "size": 16,
                "hex_bytes": "00" * 16,
            }
        ]
        declarations = global_view_declarations(body, objects, [])
        self.assertIn("#define view (*((pointer_type *)(raw)))", declarations)
        self.assertIn(
            "#define offset_view (*((const pointer_type *)(&raw[8])))", declarations
        )
        clang = find_clang()
        if clang:
            with tempfile.TemporaryDirectory() as directory:
                source = Path(directory) / "views.c"
                source.write_text(
                    "typedef int *pointer_type;\nextern unsigned char raw[];\n"
                    + "\n".join(declarations)
                    + "\nvoid f(int *p) { view = p; int **slot = &view; p = offset_view; }\n"
                )
                checked = subprocess.run(
                    [clang, "-std=gnu17", "-Werror", "-fsyntax-only", str(source)],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(checked.returncode, 0, checked.stderr)

    def test_unknown_or_short_storage_stays_incomplete_and_conflicts_fail(self):
        record = self.record()
        body = {"test": {"evidence": {"source_globals": [record]}}}
        for objects in (
            [],
            [
                {
                    "name": "short",
                    "c_name": "short",
                    "address": "0x2000",
                    "size": 16,
                    "hex_bytes": "00",
                }
            ],
        ):
            result = global_view_declarations(body, objects, [])
            self.assertIn("extern unsigned char ghidra_storage_at_2000[];", result)
            self.assertNotIn("[8]", "\n".join(result))
        body["test"]["evidence"]["source_globals"].append({**record, "size": 4})
        with self.assertRaisesRegex(ValueError, "Conflicting"):
            global_view_declarations(body, [], [])

    def test_odd_width_unknown_storage_is_not_widened_to_a_machine_integer(self):
        declaration = global_type_declaration(
            self.record(
                type_alias="unknown_bytes",
                size=7,
                declaration="typedef undefined7 unknown_bytes;",
            )
        )
        clang = find_clang()
        if not clang:
            self.skipTest("Clang is required for target C validation")
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "unknown.c"
            source.write_text(
                declaration
                + '\n_Static_assert(sizeof(unknown_bytes) == 7, "preserve native extent");\n'
            )
            checked = subprocess.run(
                [clang, "-std=gnu17", "-Werror", "-fsyntax-only", str(source)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(checked.returncode, 0, checked.stderr)

    def test_global_type_extent_mismatch_blocks_validation(self):
        body = {"test": {"evidence": {"source_globals": [self.record()]}}}
        declarations = global_view_declarations(body, [], [])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "types.h").write_text(
                "typedef unsigned char pointer_type;\n" + "\n".join(declarations)
            )
            (root / "main.c").write_text(
                '#include "types.h"\nint main(void) { return 0; }\n'
            )
            report = validate_project(str(root))
            self.assertFalse(report.is_parseable)
            self.assertTrue(
                any(
                    "native global storage extent" in item.message
                    for item in report.parse_errors
                )
            )

    def test_global_tokens_require_exact_digest_and_do_not_rewrite_literals(self):
        source = 'int f(void) { puts("sample::stored"); return sample::stored; }'
        start = source.rindex("sample::stored")
        evidence = {
            "source_sha256": hashlib.sha256(source.encode()).hexdigest(),
            "source_globals": [
                {
                    **self.record(),
                    "source": "sample::stored",
                    "spans": [[start, start + len("sample::stored")]],
                }
            ],
        }
        self.assertEqual(
            apply_native_source_tokens(source, evidence),
            'int f(void) { puts("sample::stored"); return view; }',
        )
        with self.assertRaisesRegex(ValueError, "does not match"):
            apply_native_source_tokens(source + " ", evidence)


class DiagnosticPathTests(unittest.TestCase):
    def test_repeated_errors_resolve_paths_once_and_keep_other_functions_valid(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "input.c"
            text = (
                "int broken(void) { return unknown; }\nint sound(void) { return 1; }\n"
            )
            source.write_text(text)
            functions = {
                "broken": {
                    "range": {
                        "begin": {"offset": 0},
                        "end": {"offset": text.index("\n") - 1},
                    },
                    "gaps": [],
                },
                "sound": {
                    "range": {
                        "begin": {"offset": text.index("\n") + 1},
                        "end": {"offset": len(text) - 2},
                    },
                    "gaps": [],
                },
            }
            original = Path.resolve
            with patch.object(
                Path, "resolve", autospec=True, side_effect=original
            ) as resolve:
                mark_function_validity(
                    functions, "input.c:1:25: error: unknown\n" * 200, source, root, 1
                )
                self.assertEqual(resolve.call_count, 2)
            self.assertFalse(functions["broken"]["function_valid"])
            self.assertTrue(functions["sound"]["function_valid"])


if __name__ == "__main__":
    unittest.main()
