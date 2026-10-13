"""C++ spelling and native type identity regressions, with no model calls."""

import contextlib
import copy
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
    native_name_before,
    prepare_import_symbols,
)
from clawmark.validation.quality import quality_report
from clawmark.reconstruction.writer import (
    BUILTIN_TYPE_NAMES,
    ProjectWriter,
    Reconstructor,
    RenameMap,
    canonicalize_function_definition,
    clean_decompiler_output,
    dedupe_type_definitions,
    generate_intrinsics_header,
)
from clawmark.validation.source_evidence import source_layouts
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
    def compile_types(self, declarations, assertions):
        compiler = find_clang()
        self.assertIsNotNone(
            compiler, "Clang is required for native layout regressions"
        )
        checked = subprocess.run(
            [
                compiler,
                *compiler_flags(
                    {"architecture": "x86", "bits": 64, "format": "PE"}, clang=True
                ),
                "-x",
                "c",
                "-",
            ],
            input="#include <stdint.h>\n#include <stddef.h>\n"
            + "\n".join(declarations)
            + "\n"
            + assertions,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(checked.returncode, 0, checked.stderr)

    def test_image_relative_aliases_keep_encoded_width_and_complete_identity(self):
        first = "Base *32 __((image-base-relative))"
        second = first + " *32 __((image-base-relative))"
        wide = "Base *64 __((image-base-relative))"
        definitions = [
            "typedef struct Base Base;",
            f"typedef Base *{first};",
            f"typedef {first} *{second};",
            f"typedef Base *{wide};",
            f"struct Hierarchy {{ uint32_t prefix[3]; {second} bases; }};",
            f"/* {first} */ typedef {wide} WideOffset;",
        ]
        layouts = {
            "/Hierarchy": {
                "name": "Hierarchy",
                "size": 16,
                "alignment": 4,
                "fields": [{"name": "bases", "type": "/" + second, "size": 4}],
            }
        }
        types, mapping = type_namespace(definitions, [], layouts)
        self.assertEqual(len({mapping[first], mapping[second], mapping[wide]}), 3)
        self.assertIn(f"/* {first} */", "\n".join(types))
        self.compile_types(
            types,
            f'_Static_assert(sizeof({mapping[first]}) == 4, "inner offset");\n'
            f'_Static_assert(sizeof({mapping[second]}) == 4, "outer offset");\n'
            '_Static_assert(sizeof(WideOffset) == 8, "wide offset");\n'
            '_Static_assert(sizeof(struct Hierarchy) == 16, "RTTI extent");\n'
            '_Static_assert(offsetof(struct Hierarchy, bases) == 12, "RTTI field");\n'
            '_Static_assert(_Alignof(struct Hierarchy) == 4, "RTTI alignment");',
        )
        # Older DataTypeWriter dedupe can discard the inner alias. Native
        # fields and the surviving outer alias still establish both identities.
        recovered, aliases = type_namespace(
            definitions[:1] + definitions[2:], [], layouts
        )
        self.compile_types(
            recovered, f'_Static_assert(sizeof({aliases[first]}) == 4, "inner");'
        )
        self.assertEqual(type_namespace(definitions, [], layouts), (types, mapping))

    def test_image_relative_width_conflicting_with_native_storage_stays_unresolved(
        self,
    ):
        name = "Base *32 __((image-base-relative))"
        definitions = [f"typedef Base *{name};", f"struct Box {{ {name} value; }};"]
        types, mapping = type_namespace(
            definitions,
            [],
            {
                "/Box": {
                    "name": "Box",
                    "fields": [{"name": "value", "type": "/" + name, "size": 8}],
                }
            },
        )
        self.assertNotIn(name, mapping)
        self.assertIn(name, "\n".join(types))

    def test_array_field_names_preserve_dos_layout_and_real_dimensions(self):
        definitions = [
            "struct Dos { unsigned char prefix[28]; uint16_t e_res[4][4]; "
            "uint16_t oem[2]; uint16_t e_res2[10][10]; uint32_t e_lfanew; "
            "unsigned char e_program[64]; };",
            "struct Matrix { uint16_t matrix[4][4]; };",
            "struct Natural { char prefix; uint32_t value; };",
        ]
        layouts = {
            "/DOS/Dos": {
                "name": "Dos",
                "size": 128,
                "alignment": 1,
                "fields": [
                    {"name": "e_res[4]", "type": "/word[4]", "size": 8, "offset": 28},
                    {
                        "name": "e_res2[10]",
                        "type": "/word[10]",
                        "size": 20,
                        "offset": 40,
                    },
                ],
            },
            "/Matrix": {
                "name": "Matrix",
                "size": 32,
                "alignment": 2,
                "fields": [
                    {"name": "matrix", "type": "/word[4][4]", "size": 32, "offset": 0}
                ],
            },
        }
        native = copy.deepcopy(layouts)
        types, _ = type_namespace(definitions, [], layouts)
        self.assertEqual(layouts["/DOS/Dos"]["fields"][0]["name"], "e_res[4]")
        self.assertEqual(layouts["/DOS/Dos"]["fields"][0]["emitted_name"], "e_res")
        self.assertEqual(layouts["/Matrix"], native["/Matrix"])
        self.compile_types(
            types,
            '_Static_assert(sizeof(struct Dos) == 128, "native global storage extent");\n'
            '_Static_assert(_Alignof(struct Dos) == 1, "native alignment");\n'
            '_Static_assert(offsetof(struct Dos, e_res) == 28, "reserved");\n'
            '_Static_assert(offsetof(struct Dos, e_res2) == 40, "reserved2");\n'
            '_Static_assert(offsetof(struct Dos, e_lfanew) == 60, "PE offset");\n'
            '_Static_assert(sizeof(struct Matrix) == 32, "real matrix");\n'
            '_Static_assert(_Alignof(struct Natural) == 4, "packing is scoped");',
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "include").mkdir()
            (root / "include/types.h").write_text(
                "#include <stdint.h>\n" + "\n".join(types)
            )
            actual = source_layouts(
                root,
                {"architecture": "x86", "bits": 64, "format": "PE"},
                find_clang(),
                {},
            )
        report = quality_report(
            {}, RenameMap(), {"layouts": actual}, {}, {"layouts": layouts}
        )
        self.assertEqual(report["layout_checks"][0]["status"], "pass")
        # A matching-looking spelling alone cannot establish the native shape.
        native["/DOS/Dos"]["fields"][0]["type"] = "/word[4][4]"
        uncertain, _ = type_namespace(definitions, [], native)
        self.assertIn("e_res[4][4]", "\n".join(uncertain))

    def test_odd_native_integer_values_keep_truncation_sign_and_intrinsics(self):
        writer = ProjectWriter(
            "/unused",
            {
                "architecture": "x86",
                "bits": 64,
                "format": "PE",
                "abi": {"pointer_size": 8},
            },
        )
        header = writer._generate_types_header([]).replace(
            '#include "decompiler_intrinsics.h"', generate_intrinsics_header()
        )
        assertions = [
            '_Static_assert(sizeof(sbyte) == 1 && (sbyte)-1 < 0, "signed byte");',
            '_Static_assert(sizeof(byte) == 1 && (byte)-1 == 255, "unsigned byte");',
        ]
        for width in (3, 5, 6, 7):
            mask = (1 << (8 * width)) - 1
            assertions.extend(
                [
                    f'_Static_assert((uint{width})UINT64_MAX == {mask}ULL, "unsigned truncation");',
                    f'_Static_assert((undefined{width})UINT64_MAX == {mask}ULL, "undefined truncation");',
                    f'_Static_assert((int{width}){mask}ULL == -1, "native sign bit");',
                ]
            )
        assertions.extend(
            [
                '_Static_assert(CONCAT71(0x11223344556677ULL, 0x88) == 0x1122334455667788ULL, "concat high");',
                '_Static_assert(CONCAT17(0x11, 0x22334455667788ULL) == 0x1122334455667788ULL, "concat low");',
                '_Static_assert(CONCAT12(0xff, 0xffff) == 0xffffff, "24-bit concat");',
                '_Static_assert(SUB87(0x1122334455667788ULL, 1) == 0x11223344556677ULL, "56-bit slice");',
                '_Static_assert(ZEXT78((int7)-1) == 0xffffffffffffffULL, "zero extend");',
                '_Static_assert(SEXT78((uint7)0xffffffffffffffULL) == -1, "sign extend");',
                "BADSPACEBASE *unknown_base(void *address) { return (BADSPACEBASE *)address; }",
            ]
        )
        self.compile_types([header], "\n".join(assertions))

    def test_hexadecimal_continuation_operands_are_not_address_annotations(self):
        code = (
            "unsigned calculate(unsigned value) {\n"
            "  return (value *\n"
            "          0x137f ^ value) +\n"
            "          0x605e;\n"
            "}\n"
        )
        self.assertEqual(clean_decompiler_output(code), code)
        self.compile_types([], clean_decompiler_output(code))
        self.assertEqual(
            clean_decompiler_output(
                "0x00401000  return 0; 0x00401004", address_annotations=True
            ),
            "return 0;",
        )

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

    def test_a_specialization_over_a_function_type_still_yields_valid_c(self):
        # PDB symbols name C++ types whose template arguments carry their own
        # parentheses, as in CAutoPtr<char*,&void __cdecl Free(char*)>. Those
        # must not be read as a function typedef: doing so dropped the real
        # declarators and emitted an unsanitized alias that could not parse.
        name = "CAutoPtr<char*,&void___cdecl_Free(char*)>"
        definitions = [
            f"typedef struct {name} {name}, *P{name};",
            f"struct {name} {{ char *held; }};",
        ]
        types, mapping = type_namespace(definitions, [])
        self.assertIn(name, mapping)
        self.assertIn(f"P{name}", mapping)
        for emitted in types:
            self.assertNotIn("<", emitted)
            self.assertNotIn("&", emitted)
        self.assertIn("*" + mapping[f"P{name}"], types[0])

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

    def test_lambda_and_call_operator_names_preserve_the_return_type(self):
        for name in (
            "<lambda_1>::operator()",
            "<lambda_abcdef>::operator__",
            "<lambda_1>__operator__",
            "ns::<lambda_1>__operator__",
            "ns::<lambda_1>::operator()<int>",
            "owner<int>::operator[]",
            "owner<int>::operator=",
            "owner<int>::operator<<",
            "owner<int>::operator>>",
            "owner<int>::operator<=>",
            "owner<int>::operator new[]",
            "owner<lambda_1>::read",
            "owner <int>::read",
            "::read",
            "::ns::read",
        ):
            with self.subTest(name=name):
                source = f"/* {name} */\nlong {name}(int value) {{ return value; }}"
                result = canonicalize_function_definition(source, "native_handler")
                self.assertEqual(
                    result,
                    f"/* {name} */\nlong native_handler(int value) {{ return value; }}",
                )
                prototype = ProjectWriter._extract_prototype(result, "native_handler")
                self.assertEqual(prototype, "long native_handler(int value)")
                self.compile_types([prototype + ";", result], "")

    def test_msvc_decorated_rtti_scope_binds_the_whole_global(self):
        # Ghidra can wrap an MSVC RTTI type encoding before ::RTTI_Type_Descriptor.
        # Binding only its last `Z` leaves an invalid expression in the export.
        qualified = ".P6APEBXAEBURequest@v2@stick@@Z\n          ::RTTI_Type_Descriptor"
        code = f"TypeDescriptor *lookup(void) {{ return &{qualified}; }}"
        end = code.index("RTTI_Type_Descriptor") + len("RTTI_Type_Descriptor")
        span = native_name_before(code[:end])
        self.assertIsNotNone(span)
        self.assertEqual(code[slice(*span)], qualified)
        alias = "ghidra_global_at_180096000_test"
        evidence = {
            "source_sha256": hashlib.sha256(code.encode()).hexdigest(),
            "source_globals": [
                {
                    "source": qualified,
                    "alias": alias,
                    "spans": [[span[0], span[1]]],
                }
            ],
        }
        rewritten = apply_native_source_tokens(code, evidence)
        self.assertEqual(
            rewritten,
            f"TypeDescriptor *lookup(void) {{ return &{alias}; }}",
        )
        self.compile_types(
            [
                "typedef struct TypeDescriptor { void *vtable; void *name; } TypeDescriptor;",
                f"TypeDescriptor {alias};",
            ],
            rewritten,
        )

    def test_msvc_quoted_local_scope_is_one_complete_identity(self):
        namespace = "`protected:_void___cdecl_CWinApp::UpdatePrinterSelection(int)___ptr64'::__l1"
        native = namespace + "::dtor_1"
        source = f"/* {native} */\nvoid {native}(int value) {{ (void)value; }}"
        span = native_name_before("void " + native)
        self.assertEqual(span, (5, 5 + len(native)))
        result = canonicalize_function_definition(source, "native_destructor")
        self.assertEqual(
            result,
            f"/* {native} */\nvoid native_destructor(int value) {{ (void)value; }}",
        )
        names = RenameMap()
        names.reserve_function_names(
            ["dtor$1"],
            [{"name": "dtor$1", "provenance": {"namespace": namespace}}],
        )
        names.add_function_rename("dtor$1", "native_destructor")
        caller = f'void caller(void) {{ const char *s = "{native}"; {native}(1); }}'
        renamed = names.apply_function_renames(caller)
        self.assertIn(f'"{native}"', renamed)
        self.assertIn("native_destructor(1);", renamed)
        self.compile_types([result, renamed], "")

    def test_native_internal_overloads_bind_each_call_before_lexical_cleanup(self):
        source = (
            "int main(void) { /* ns::operator__<> */ "
            "int (*step)(int) = ns::operator__<>; "
            "return ns::operator__<>(2) + ns::operator__<>(3); }"
        )
        bindings = []
        for argument, address in ((2, "0x2000"), (3, "0x3000")):
            start = source.index(f"ns::operator__<>({argument})")
            bindings.append(
                {
                    "source": "ns::operator__<>",
                    "spans": [[start, start + len("ns::operator__<>")]],
                    "target": address,
                }
            )

        class NativeFixture(FakeBackend):
            def get_type_layouts(self):
                return {}

            def get_functions_list(self):
                return [
                    {
                        **item,
                        **(
                            {
                                "original_name": "operator()<>",
                                "provenance": {"namespace": "ns"},
                            }
                            if item["address"] != "0x1000"
                            else {}
                        ),
                    }
                    for item in super().get_functions_list()
                ]

            def get_function_evidence(self, address, *, normalized=False):
                code = self.codes[address]
                return {
                    "origin": "ghidra",
                    "source_sha256": hashlib.sha256(code.encode()).hexdigest(),
                    "source_calls": bindings if address == "0x1000" else [],
                    "source_function_references": [
                        {
                            "source": "ns::operator__<>",
                            "spans": [
                                [
                                    source.index("ns::operator__<>;"),
                                    source.index("ns::operator__<>;")
                                    + len("ns::operator__<>"),
                                ]
                            ],
                            "target": "0x3000",
                        }
                    ]
                    if address == "0x1000"
                    else [],
                }

        backend = NativeFixture(
            {
                "0x1000": source,
                "0x2000": "int ns::operator()<>(int value) { return value + 1; }",
                "0x3000": "int ns::operator()<>(int value) { return value + 2; }",
            }
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "binary").write_bytes(b"static overload fixture")
            for resume in (False, True):
                with contextlib.redirect_stdout(io.StringIO()):
                    completed = Reconstructor(backend, None).run(
                        str(root / "binary"),
                        str(root / "out"),
                        cache_dir=str(root / "cache"),
                        max_llm_calls=0,
                        no_rewrite=True,
                        resume=resume,
                    )
                self.assertTrue(
                    completed, (root / "out/RECONSTRUCTION_REPORT.md").read_text()
                )
                manifest = json.loads((root / "out/MANIFEST.json").read_text())
                functions = {item["address"]: item for item in manifest["functions"]}
                caller = root / "out" / functions["0x1000"]["source_file"]
                first, second = (
                    functions[address]["emitted_name"]
                    for address in ("0x2000", "0x3000")
                )
                self.assertNotEqual(first, second)
                self.assertIn(f"return {first}(2) + {second}(3);", caller.read_text())
                self.assertIn(f"int (*step)(int) = {second};", caller.read_text())
                self.assertIn("/* ns::operator__<> */", caller.read_text())

    def test_call_operator_returning_array_pointer_preserves_its_extent(self):
        for name in ("operator()<>", "ns::<lambda_1>::operator()<int>"):
            with self.subTest(name=name):
                source = (
                    f"unsigned char (*)[32] {name}(unsigned char (*data)[32]) "
                    "{ return data; }"
                )
                result = canonicalize_function_definition(source, "read_block")
                prototype = ProjectWriter._extract_prototype(result, "read_block")
                self.assertEqual(
                    prototype,
                    "unsigned char (*read_block(unsigned char (*data)[32]))[32]",
                )
                self.compile_types(
                    [prototype + ";", result],
                    "_Static_assert(__builtin_types_compatible_p("
                    "__typeof__(read_block(0)), unsigned char (*)[32]), "
                    '"array return extent");',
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

    def test_ghidra_conflict_types_use_the_decompiler_spelling(self):
        # DataTypeWriter exports Ghidra's dotted conflict name; the decompiler
        # prints it with an underscore in bodies and in extracted prototypes.
        definitions = [
            "typedef struct _SLIST_ENTRY _SLIST_ENTRY, *PSLIST_ENTRY;",
            "typedef struct _SLIST_ENTRY *PSLIST_ENTRY.conflict;",
            "typedef struct _SLIST_ENTRY *PSLIST_ENTRY.conflict1;",
            "struct _SLIST_ENTRY { PSLIST_ENTRY Next; };",
        ]
        types, mapping = type_namespace(definitions, [])
        self.assertEqual(mapping["PSLIST_ENTRY.conflict"], "PSLIST_ENTRY_conflict")
        self.assertEqual(mapping["PSLIST_ENTRY.conflict1"], "PSLIST_ENTRY_conflict1")
        self.assertIn("typedef struct _SLIST_ENTRY *PSLIST_ENTRY_conflict;", types)
        self.assertNotIn("PSLIST_ENTRY", mapping)
        body = (
            "PSLIST_ENTRY_conflict pop(PSLIST_ENTRY head) "
            "{ return (PSLIST_ENTRY_conflict)head->Next; }"
        )
        # The body already carries the declared spelling, so it is unchanged
        # and compiles against the rewritten declarations.
        self.assertEqual(rewrite_type_names(body, mapping), body)
        self.compile_types([*types, body], "")

    def test_ghidra_conflict_spelling_held_by_another_type_stays_aliased(self):
        definitions = [
            "typedef int ENTRY_conflict;",
            "typedef long ENTRY.conflict;",
        ]
        _, mapping = type_namespace(definitions, [])
        self.assertNotIn("ENTRY_conflict", mapping)
        alias = mapping["ENTRY.conflict"]
        self.assertTrue(alias.startswith("ghidra_ENTRY_conflict_"))
        body = "ENTRY_conflict f(void) { return 0; }"
        self.assertEqual(rewrite_type_names(body, mapping), body)

    def test_native_type_cast_before_a_parenthesized_expression_is_rewritten(self):
        native = "basic_filebuf<char,std::char_traits<char>_>"
        source = f"unsigned char f(int value) {{ return ({native})(value == 1); }}"
        rewritten = rewrite_type_names(source, {native: "native_filebuf"})
        self.assertIn("return (native_filebuf)(value == 1);", rewritten)
        self.compile_types(["typedef unsigned char native_filebuf;", rewritten], "")
        # A local callback shadows a same-spelled native type. Constructor and
        # qualified method calls are likewise not casts.
        callback = "int f(int (*kind)(int)) { return (kind)(3); }"
        self.assertEqual(
            rewrite_type_names(callback, {"kind": "native_kind"}), callback
        )
        calls = f"{native}(1); ns::{native}::read(2);"
        self.assertEqual(rewrite_type_names(calls, {native: "native_filebuf"}), calls)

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

    def test_direct_cpp_imports_without_thunks_drop_the_dll_container(self):
        imports = [
            {
                "name": "good",
                "library": f"MSVCP140.DLL::{namespace} (GhidraClass)",
                "signature": "int good(void *)",
                "signature_source": "IMPORTED",
            }
            for namespace in ("std::ios_base", "other::ios_base")
        ]
        imports, functions = prepare_import_symbols(imports, [])
        self.assertEqual(functions, [])
        names = RenameMap()
        names.set_import_aliases(imports)
        source = (
            "int f(void *p) { /* std::ios_base::good(p) */ "
            "return std::ios_base::good(p) + other::ios_base::good(p) + good(p); }"
        )
        result = names.apply_function_renames(source)
        first, second = [item["c_name"] for item in imports]
        self.assertNotEqual(first, second)
        self.assertIn(f"return {first}(p) + {second}(p) + good(p);", result)
        self.assertIn("/* std::ios_base::good(p) */", result)
        self.compile_types(
            [
                f"int {first}(void *);",
                f"int {second}(void *);",
                "int good(void *);",
                result,
            ],
            "",
        )

    def test_cpp_imports_shared_by_libraries_are_not_bound_by_short_names(self):
        imports = [
            {
                "name": "read",
                "library": library + "::sample",
                "signature": "int read(int)",
            }
            for library in ("FIRST.DLL", "SECOND.DLL")
        ]
        imports, _ = prepare_import_symbols(imports, [])
        names = RenameMap()
        names.set_import_aliases(imports)
        self.assertTrue(all(item.get("unresolved_overload") for item in imports))
        source = "void f(void) { sample::read(1); read(2); }"
        self.assertEqual(names.apply_function_renames(source), source)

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
        bodies = {
            "caller": {
                "code": "int caller(void) { return sample::step(2) + other::step(3); }"
            }
        }
        Reconstructor._resolve_ambiguous_call_sites(
            bodies, {"caller": ["first"]}, functions, names
        )
        self.assertIn(f"return {first}(2) + other::step(3);", bodies["caller"]["code"])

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
