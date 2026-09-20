"""C++ spelling and native type identity regressions, with no model calls."""

import contextlib
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from clawmark.reconstruction.symbols import (
    apply_native_source_tokens,
    native_import_call_targets,
    prepare_import_symbols,
)
from clawmark.validation.quality import quality_report
from clawmark.reconstruction.writer import (
    BUILTIN_TYPE_NAMES,
    ProjectWriter,
    Reconstructor,
    RenameMap,
    canonicalize_function_definition,
    dedupe_type_definitions,
)
from clawmark.validation.target import (
    compiler_flags,
    find_clang,
    rewrite_type_names,
    target_declarations,
    type_namespace,
)
from tests.support import FakeBackend


def token_evidence(code: str, source: str, alias: str, declaration: str) -> dict:
    """One native token at the first occurrence, leaving identically named locals."""
    start = code.index(source)
    return {
        "origin": "ghidra",
        "source_sha256": hashlib.sha256(code.encode()).hexdigest(),
        "source_types": [
            {
                "source": source,
                "alias": alias,
                "declaration": declaration,
                "path": "/fixture/" + source,
                "spans": [[start, start + len(source)]],
            }
        ],
    }


class NativeTypeTests(unittest.TestCase):
    def test_template_specializations_and_pointer_aliases_are_distinct(self):
        definitions = [
            "typedef struct pair<char, box<int>> pair<char, box<int>>, *Ppair<char, box<int>>;",
            "struct pair<char, box<int>> { int first; };",
            "typedef struct pair<long, box<int>> pair<long, box<int>>, *Ppair<long, box<int>>;",
            "struct pair<long, box<int>> { long first; };",
        ]
        self.assertEqual(dedupe_type_definitions(definitions), definitions)
        types, mapping = type_namespace(definitions, [])
        self.assertNotEqual(
            mapping["pair<char, box<int>>"], mapping["pair<long, box<int>>"]
        )
        self.assertTrue(all("<" not in item for item in types))
        self.assertIn("*" + mapping["Ppair<char, box<int>>"], types[0])
        self.assertIn("long first", types[3])

    def test_pointer_annotations_are_not_function_typedefs(self):
        definitions, _ = type_namespace(
            [
                "typedef pointer pointer __((offset(0x18)));",
                "typedef pointer relative_ptr __((offset(0x20)));",
            ],
            [],
        )
        kept = dedupe_type_definitions(definitions, BUILTIN_TYPE_NAMES)
        self.assertEqual(len(kept), 1)
        self.assertIn("relative_ptr", kept[0])
        self.assertIn("/* Ghidra pointer annotation: __((offset(0x20))) */", kept[0])
        comment = "/* native pointer __((offset(0x18))) */"
        annotated, _ = type_namespace([comment + "\ntypedef int native_int;"], [])
        self.assertTrue(annotated[0].startswith(comment))

    def test_native_layout_checks_follow_the_exported_type_name(self):
        recovered = {"name": "box<int>", "size": 4, "alignment": 4, "fields": []}
        report = quality_report(
            {},
            RenameMap(),
            {"layouts": {"native_box": {"size": 4, "alignment": 4, "fields": {}}}},
            {},
            {
                "layouts": {"/sample/box<int>": recovered},
                "type_renames": {"box<int>": "native_box"},
            },
        )
        self.assertEqual(report["layout_checks"][0]["status"], "pass")
        self.assertEqual(report["layout_checks"][0]["type"], "/sample/box<int>")

    def test_cpp_definitions_replace_the_complete_qualified_name(self):
        for name in (
            "std::ctype<char>::do_widen",
            "std::__cxx11::stringbuf::~stringbuf",
            "owner<pair<int, box<char>>>::~owner",
            "switchD_00220694::caseD_0",
        ):
            with self.subTest(name=name):
                source = f"/* {name} */\nlong {name}(int value) {{ return value; }}"
                result = canonicalize_function_definition(source, "func_1000")
                self.assertIn("long func_1000(int value)", result)
                self.assertIn(f"/* {name} */", result)
                self.assertEqual(
                    ProjectWriter._extract_prototype(result, "func_1000"),
                    "long func_1000(int value)",
                )

    def test_type_renames_do_not_change_qualified_function_aliases(self):
        types, mapping = type_namespace(["struct box<int> { int value; };"], [])
        source = (
            'int f(box<int> *value) { /* box<int> */ puts("box<int>"); '
            "return ns::box<int>::read(value); }"
        )
        rewritten = rewrite_type_names(source, mapping)
        self.assertIn(mapping["box<int>"] + " *value", rewritten)
        self.assertIn("ns::box<int>::read(value)", rewritten)
        self.assertIn('"box<int>"', rewritten)
        self.assertIn("/* box<int> */", rewritten)
        names = RenameMap()
        names.reserve_function_names(
            ["read"],
            [
                {
                    "name": "read",
                    "provenance": {"namespace": "ns::box<int> (GhidraClass)"},
                }
            ],
        )
        names.add_function_rename("read", "read_value")
        self.assertIn(
            "return read_value(value);", names.apply_function_renames(rewritten)
        )
        self.assertTrue(any(item.startswith("typedef struct") for item in types))

    def test_external_namespace_is_not_part_of_a_cpp_call_spelling(self):
        names = RenameMap()
        names.set_imports(["flush"])
        names.reserve_function_names(
            [],
            [
                {
                    "name": "fcn.1000",
                    "original_name": "flush",
                    "is_import": True,
                    "provenance": {"namespace": "<EXTERNAL>::std::ostream"},
                    "thunk_target": {"name": "flush", "external": True},
                }
            ],
        )
        self.assertEqual(
            names.apply_function_renames("std::ostream::flush(stream);"),
            "flush(stream);",
        )

    def test_pointer_to_array_return_declarator_keeps_its_extent(self):
        source = (
            "unsigned char (*) [16] native(unsigned char (*data)[16]) { return data; }"
        )
        result = canonicalize_function_definition(source, "read_block")
        self.assertEqual(
            result,
            "unsigned char (*read_block(unsigned char (*data)[16]))[16]  { return data; }",
        )
        self.assertEqual(
            ProjectWriter._extract_prototype(result, "read_block"),
            "unsigned char (*read_block(unsigned char (*data)[16]))[16]",
        )
        self.assertEqual(
            canonicalize_function_definition(result, "renamed"),
            result.replace("read_block", "renamed"),
        )
        if find_clang():
            with tempfile.TemporaryDirectory() as directory:
                source = Path(directory) / "check.c"
                source.write_text(
                    ProjectWriter._extract_prototype(result, "read_block")
                    + ";\n"
                    + result
                    + "\n_Static_assert(__builtin_types_compatible_p(__typeof__(read_block(0)), "
                    'unsigned char (*)[16]), "array return extent");\n'
                )
                checked = subprocess.run(
                    [find_clang(), *compiler_flags({}, clang=True), str(source)],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(checked.returncode, 0, checked.stderr)

    def test_cpp_imports_keep_namespaces_and_ambiguous_overloads_distinct(self):
        imports = [
            {
                "name": "read",
                "library": f"<EXTERNAL>::{namespace}",
                "signature": "int read(int)",
                "signature_source": "ANALYSIS",
            }
            for namespace in ("first", "second", "overloaded", "overloaded")
        ]
        imports.append({"name": "read", "library": "<EXTERNAL>"})
        functions = [
            {
                "name": f"thunk_{index}",
                "original_name": "read",
                "is_import": True,
                "provenance": {"namespace": item["library"]},
                "thunk_target": {"name": "read", "external": True},
            }
            for index, item in enumerate(imports)
        ]
        imports, functions = prepare_import_symbols(imports, functions)
        first, second = imports[0]["c_name"], imports[1]["c_name"]
        self.assertNotEqual(first, second)
        self.assertNotIn("c_name", imports[-1])
        self.assertTrue(imports[2]["unresolved_overload"])
        names = RenameMap()
        names.set_imports(["read", first, second])
        names.reserve_function_names([], functions)
        code = "first::read(1); second::read(2); overloaded::read(3); read(0, 0, 0);"
        self.assertEqual(
            names.apply_function_renames(code),
            f"{first}(1); {second}(2); overloaded::read(3); read(0, 0, 0);",
        )
        declarations = target_declarations(imports, [])
        self.assertIn(f"extern int {first}(int);", declarations)
        self.assertIn(f"extern int {second}(int);", declarations)
        self.assertNotIn("overloaded", declarations)
        self.assertIn("extern ssize_t read(int, void *, size_t);", declarations)

    def test_call_edges_resolve_overloads_without_stealing_local_callbacks(self):
        imports = [
            {"name": "step", "library": "<EXTERNAL>::sample"},
            {"name": "step", "library": "<EXTERNAL>::sample"},
        ]
        functions = [
            {
                "name": name,
                "original_name": "step",
                "is_import": True,
                "signature": f"{kind} step({kind} value)",
                "provenance": {
                    "namespace": "<EXTERNAL>::sample",
                    "signature_source": "ANALYSIS",
                },
                "thunk_target": {"name": "step", "address": address, "external": True},
            }
            for name, address, kind in (
                ("first", "0x9000", "int"),
                ("second", "0xa000", "long"),
            )
        ]
        imports, functions = prepare_import_symbols(imports, functions)
        first = functions[0]["thunk_target"]["c_name"]
        second = functions[1]["thunk_target"]["c_name"]
        self.assertNotEqual(first, second)
        self.assertIn(
            f"extern int {first}(int value);", target_declarations(imports, [])
        )
        names = RenameMap()
        names.reserve_function_names(["caller"], functions)
        code = "int caller(int (*step)(int)) { return step(1) + sample::step(2); }"
        for called, expected in (
            (["first"], first),
            (["second"], second),
            (["first", "second"], "sample::step"),
        ):
            with self.subTest(called=called):
                bodies = {"caller": {"code": code}}
                Reconstructor._resolve_ambiguous_call_sites(
                    bodies, {"caller": called}, functions, names
                )
                self.assertIn(
                    "return step(1) + " + expected + "(2);", bodies["caller"]["code"]
                )

    def test_conflicting_thunk_prototypes_leave_an_overload_unresolved(self):
        functions = [
            {
                "name": f"thunk_{index}",
                "original_name": "step",
                "is_import": True,
                "signature": f"{kind} step(int value)",
                "provenance": {
                    "namespace": "<EXTERNAL>::sample",
                    "signature_source": "ANALYSIS",
                },
                "thunk_target": {"name": "step", "address": "0x9000", "external": True},
            }
            for index, kind in enumerate(("int", "void"))
        ]
        imports, functions = prepare_import_symbols(
            [{"name": "step", "library": "<EXTERNAL>::sample"}] * 2, functions
        )
        self.assertTrue(
            all(item["thunk_target"]["unresolved_overload"] for item in functions)
        )
        self.assertNotIn("step", target_declarations(imports, []))

    def test_native_token_positions_disambiguate_types_and_preserve_text(self):
        code = 'void f(string *data, string *object) { int string=1; puts("string"); }'
        evidence = token_evidence(
            code, "string", "native_chars", "typedef char native_chars;"
        )
        result = apply_native_source_tokens(code, evidence)
        self.assertEqual(
            result,
            'void f(native_chars *data, string *object) { int string=1; puts("string"); }',
        )
        with self.assertRaisesRegex(ValueError, "does not match"):
            apply_native_source_tokens(code + "\n", evidence)
        evidence["source_types"][0]["spans"][0][0] += 1
        with self.assertRaisesRegex(ValueError, "does not match"):
            apply_native_source_tokens(code, evidence)

    def test_individual_call_targets_share_original_offsets_with_type_bindings(self):
        code = (
            'int f(cb *step) { /* sample::step */ puts("sample::step"); '
            "return step(1) + sample::step(2) + sample::step(3); }"
        )
        evidence = token_evidence(
            code, "cb", "native_callback", "typedef int native_callback(int);"
        )
        evidence["source_calls"] = []
        source = "sample::step"
        functions = []
        for argument, address, name in (
            (2, "0x2000", "step_int"),
            (3, "0x3000", "step_long"),
        ):
            start = code.index(f"{source}({argument})")
            evidence["source_calls"].append(
                {
                    "source": source,
                    "spans": [[start, start + len(source)]],
                    "target": address,
                }
            )
            functions.append(
                {
                    "address": address,
                    "is_import": True,
                    "thunk_target": {"external": True, "c_name": name},
                }
            )
        functions.append({"address": "0x4000", "is_import": True, "thunk_target": None})
        result = apply_native_source_tokens(
            code, evidence, native_import_call_targets(functions)
        )
        self.assertIn("native_callback *step", result)
        self.assertIn("return step(1) + step_int(2) + step_long(3);", result)
        self.assertIn('/* sample::step */ puts("sample::step")', result)
        unresolved = apply_native_source_tokens(code, evidence, {"0x2000": "step_int"})
        self.assertIn("step_int(2) + sample::step(3)", unresolved)
        evidence["source_calls"][0]["spans"] = [[0, 3]]
        with self.assertRaisesRegex(ValueError, "does not match"):
            apply_native_source_tokens(
                code, evidence, native_import_call_targets(functions)
            )

    def test_native_byte_references_keep_unknown_extent_and_byte_lvalue(self):
        code = "int main(int index) { return (byte)(&DAT_5000)[index]; }"
        start = code.index("DAT_5000")
        binding = {
            "source": "DAT_5000",
            "spans": [[start, start + len("DAT_5000")]],
            "alias": "ghidra_bytes_at_5000",
            "declaration": "extern unsigned char ghidra_bytes_at_5000[];",
            "address": "0x5000",
            "extent": None,
        }

        class NativeFixture(FakeBackend):
            def get_type_layouts(self):
                return {}

            def get_function_evidence(self, address, *, normalized=False):
                return {
                    "origin": "ghidra",
                    "source_sha256": hashlib.sha256(code.encode()).hexdigest(),
                    "source_objects": [binding],
                }

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "binary").write_bytes(b"static fixture")
            with contextlib.redirect_stdout(io.StringIO()):
                completed = Reconstructor(NativeFixture({"0x1000": code}), None).run(
                    str(root / "binary"),
                    str(root / "out"),
                    cache_dir=str(root / "cache"),
                    max_llm_calls=0,
                    no_rewrite=True,
                )
            self.assertTrue(
                completed, (root / "out/RECONSTRUCTION_REPORT.md").read_text()
            )
            self.assertIn(
                binding["declaration"], (root / "out/include/types.h").read_text()
            )
            source = "\n".join(
                path.read_text() for path in (root / "out/src").glob("*.c")
            )
            self.assertIn("(byte)(&(ghidra_bytes_at_5000[0]))[index]", source)
            evidence = json.loads((root / "out/EVIDENCE.json").read_text())
            self.assertIsNone(
                evidence["packets"]["0x1000"]["source_objects"][0]["extent"]
            )

    @unittest.skipUnless(find_clang(), "Clang is required for C export validation")
    def test_cpp_and_omitted_callback_types_export_without_a_provider(self):
        code = (
            "int ns::box<int>::run(cb *callback, int value) { return callback(value); }"
        )

        class NativeFixture(FakeBackend):
            def get_detected_types(self):
                return [
                    "struct box<int> {};",
                    "typedef pointer pointer __((offset(0x18))); ",
                ]

            def get_type_layouts(self):
                return {
                    "/Demangler/ns/box<int>": {
                        "name": "box<int>",
                        "size": 1,
                        "alignment": 1,
                        "fields": [],
                    }
                }

            def get_function_evidence(self, address, *, normalized=False):
                return token_evidence(
                    code, "cb", "native_callback", "typedef int native_callback(int);"
                )

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "binary").write_bytes(b"static fixture")
            with contextlib.redirect_stdout(io.StringIO()):
                completed = Reconstructor(NativeFixture({"0x1000": code}), None).run(
                    str(root / "binary"),
                    str(root / "out"),
                    cache_dir=str(root / "cache"),
                    max_llm_calls=0,
                    no_rewrite=True,
                )
            self.assertTrue(
                completed, (root / "out/RECONSTRUCTION_REPORT.md").read_text()
            )
            types = (root / "out/include/types.h").read_text()
            self.assertIn("typedef int native_callback(int);", types)
            self.assertIn("__ghidra_storage[1]", types)
            manifest = json.loads((root / "out/MANIFEST.json").read_text())
            self.assertEqual(manifest["coverage"]["parseable_functions"], 1)


if __name__ == "__main__":
    unittest.main()
