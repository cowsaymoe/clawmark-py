"""Static accuracy, provenance, cache, and bounded-planning regressions."""

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from clawmark.reconstruction.symbols import ReferenceMatcher
from clawmark.backends.ghidra_worker import split_type_definitions
from clawmark.reconstruction.context import dependency_order, pack_context
from clawmark.validation.quality import compare_function, quality_report
from clawmark.reconstruction.store import ReconstructionStore
from clawmark.reconstruction.writer import (
    Reconstructor,
    RenameMap,
    dedupe_type_definitions,
    ProjectWriter,
    generate_intrinsics_header,
)
from clawmark.validation.source_evidence import source_facts
from clawmark.validation.target import (
    find_clang,
    compiler_flags,
    order_type_declarations,
    rewrite_type_names,
    type_namespace,
)
from tests.support import FakeBackend
from clawmark.validation.upload import validate_upload
from clawmark.zeropath import PackagingError


INFO = {
    "architecture": "x86",
    "format": "elf",
    "bits": 64,
    "endianness": "little",
    "abi": {"pointer_size": 8, "long_size": 8, "int_size": 4},
}


class SymbolTests(unittest.TestCase):
    def test_function_typedefs_are_not_deduplicated_as_parameter_types(self):
        declarations = [
            "typedef void (bio_info_cb)(struct bio_st *, int, char *, int, long, long);",
            "typedef int other_cb(int);",
            "typedef struct holder { int (*callback)(int); } holder;",
        ]
        self.assertEqual(dedupe_type_definitions(declarations), declarations)

    def test_native_names_and_thunks_resolve_at_calls_and_pointer_references(self):
        names = RenameMap()
        functions = [
            {
                "name": "fcn.00401000",
                "original_name": "FUN_00401000",
                "address": "0x401000",
            },
            {
                "name": "command_wrapper",
                "original_name": "command_wrapper",
                "address": "0x402000",
                "is_import": True,
                "thunk_target": {
                    "name": "system",
                    "address": "0x9000",
                    "external": True,
                },
            },
        ]
        names.reserve_function_names(["fcn.00401000"], functions)
        names.add_function_rename("fcn.00401000", "func_00401000")
        source = 'void f(void) { FUN_00401000(); void *p = &FUN_00401000; command_wrapper("hi"); }'
        result = names.apply_function_renames(source)
        self.assertIn("func_00401000();", result)
        self.assertIn("&func_00401000", result)
        self.assertIn('system("hi")', result)

    def test_unusual_names_literals_and_local_shadowing(self):
        names = RenameMap()
        names.add_global_renames(
            {
                "version@LIB_1": "versioned",
                "obj.value": "object_value",
                "counter": "global_counter",
            }
        )
        source = 'int f(int counter) { /* version@LIB_1 */ puts("version@LIB_1"); return counter + version@LIB_1 + obj.value; }'
        result = names.apply_global_renames(source)
        self.assertIn("return counter + versioned + object_value", result)
        self.assertIn('puts("version@LIB_1")', result)
        self.assertIn("/* version@LIB_1 */", result)

    def test_ambiguous_native_alias_is_not_assigned_to_first_function(self):
        names = RenameMap()
        names.reserve_function_names(
            ["one", "two"],
            [
                {"name": "one", "original_name": "duplicate", "address": "0x1000"},
                {"name": "two", "original_name": "duplicate", "address": "0x2000"},
            ],
        )
        names.add_function_rename("one", "first")
        names.add_function_rename("two", "second")
        self.assertEqual(names.apply_function_renames("duplicate();"), "duplicate();")

    def test_callback_parameters_and_second_declarators_shadow_native_names(self):
        names = RenameMap()
        names.add_function_rename("target", "renamed")
        code = "int f(int (*target)(int)) { return target(3); }"
        self.assertEqual(names.apply_function_renames(code), code)
        names.add_global_renames({"local": "global_local"})
        code = "int f(void) { int first=0, local=1; return first+local; }"
        self.assertEqual(names.apply_global_renames(code), code)

    def test_trie_preserves_boundaries_and_longest_alias(self):
        aliases = {f"sym{i}@LIB": f"renamed{i}" for i in range(10000)}
        aliases["sym9@LIB_2"] = "extended"
        matcher = ReferenceMatcher(aliases)
        result = matcher.sub(
            lambda match: aliases.get(match.group(), match.group()),
            "sym9@LIB_2 + sym9999@LIB + xsym9@LIB + sym9@LIB.more",
        )
        self.assertEqual(result, "extended + renamed9999 + xsym9@LIB + sym9@LIB.more")


class PlanningTests(unittest.TestCase):
    def test_metadata_is_not_cached_when_a_deadline_fails_on_context_exit(self):
        class DeadlineFixture(FakeBackend):
            boundaries = 0

            @contextlib.contextmanager
            def deadline(self, seconds=60):
                self.boundaries += 1
                boundary = self.boundaries
                yield
                if boundary == 2:
                    raise TimeoutError("metadata session died")

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "binary").write_bytes(b"fixture")
            with contextlib.redirect_stdout(io.StringIO()):
                result = Reconstructor(DeadlineFixture(), None).run(
                    str(root / "binary"),
                    str(root / "out"),
                    cache_dir=str(root / "cache"),
                    max_llm_calls=0,
                )
            self.assertFalse(result)
            store = ReconstructionStore(str(root / "cache"))
            self.assertEqual(
                store.connection.execute(
                    "SELECT count(*) FROM artifacts WHERE stage='metadata'"
                ).fetchone()[0],
                0,
            )
            store.close()

    def test_selective_evidence_limit_is_stable_across_resumes(self):
        class EvidenceFixture(FakeBackend):
            def __init__(self):
                super().__init__(
                    {
                        "0x1000": "int main(void){return 0;}",
                        "0x2000": "int other(void){return 1;}",
                    }
                )
                self.queries = []

            def get_function_evidence(self, address, normalized=False):
                if normalized:
                    self.queries.append(address)
                return {"origin": "fixture", "address": address, "calls": [], "cfg": []}

            def get_type_layouts(self):
                return {}

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "binary"
            binary.write_bytes(b"fixture")
            backend = EvidenceFixture()
            for resume in (False, True):
                with contextlib.redirect_stdout(io.StringIO()):
                    Reconstructor(backend, None).run(
                        str(binary),
                        str(root / "out"),
                        cache_dir=str(root / "cache"),
                        resume=resume,
                        evidence="selective",
                        max_evidence_functions=1,
                        max_llm_calls=0,
                    )
                self.assertEqual(backend.queries, ["0x1000"])
            packet = json.loads((root / "out/EVIDENCE.json").read_text())
            self.assertEqual(packet["selective"]["0x2000"]["gaps"][0]["kind"], "limit")

    def test_iterative_recursive_dependencies_and_stable_order(self):
        graph = {"a": ["b"], "b": ["a", "c"], "c": []}
        addresses = {"a": "0x1", "b": "0x2", "c": "0x3"}
        self.assertEqual(dependency_order(graph, addresses), [["c"], ["a", "b"]])
        count = 10000
        ordered = dependency_order(
            {str(i): [str(i + 1)] for i in range(count - 1)},
            {str(i): hex(i) for i in range(count)},
        )
        self.assertEqual(ordered[0], [str(count - 1)])
        self.assertEqual(len(ordered), count)

    def test_selective_evidence_worker_failure_is_reported_and_retryable(self):
        class EvidenceFixture(FakeBackend):
            def __init__(self):
                super().__init__(
                    {
                        "0x1000": "int main(void){return 0;}",
                        "0x2000": "int other(void){return 1;}",
                    }
                )
                self.queries = []
                self.crash = True
                self.alive = False

            def open_binary(self, source, deep=False):
                self.alive = True
                return super().open_binary(source, deep)

            def is_alive(self):
                return self.alive

            def close(self):
                self.alive = False

            def get_function_evidence(self, address, normalized=False):
                if normalized:
                    self.queries.append(address)
                    if self.crash:
                        self.alive = False
                        raise RuntimeError("worker crashed")
                return {"origin": "fixture", "address": address, "calls": [], "cfg": []}

            def get_type_layouts(self):
                return {}

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "binary"
            binary.write_bytes(b"fixture")
            backend = EvidenceFixture()

            def run(resume):
                with contextlib.redirect_stdout(io.StringIO()):
                    Reconstructor(backend, None).run(
                        str(binary),
                        str(root / "out"),
                        cache_dir=str(root / "cache"),
                        resume=resume,
                        evidence="selective",
                        max_evidence_functions=100,
                        max_llm_calls=0,
                    )
                return json.loads((root / "out/EVIDENCE.json").read_text())["selective"]

            packets = run(False)
            self.assertEqual(backend.queries, ["0x1000"])
            self.assertEqual(packets["0x1000"]["gaps"][0]["kind"], "query_failed")
            self.assertEqual(
                packets["0x2000"]["gaps"][0]["kind"], "backend_unavailable"
            )
            self.assertIn("worker crashed", packets["0x2000"]["gaps"][0]["reason"])
            backend.crash = False
            packets = run(True)
            self.assertEqual(backend.queries, ["0x1000", "0x1000", "0x2000"])
            self.assertTrue(all(not packet.get("gaps") for packet in packets.values()))
            run(True)
            self.assertEqual(backend.queries, ["0x1000", "0x1000", "0x2000"])

    def test_context_keeps_complete_records_and_omission_counts(self):
        records = [
            {"kind": "type", "declaration": "typedef int needed;"},
            {"kind": "string", "string": "x" * 1000},
            {
                "kind": "type",
                "declaration": "struct irrelevant { " + "int a; " * 1000 + "};",
            },
        ]
        result = pack_context(INFO, records, "unknown type needed", 500, 256)
        packet = json.loads(result)
        self.assertEqual(packet["records"], [records[0]])
        self.assertEqual(packet["omitted_records"], 2)
        self.assertLessEqual(len(result.encode()), 500)

    def test_additive_store_migration_and_binary_scoped_links(self):
        with tempfile.TemporaryDirectory() as root:
            store = ReconstructionStore(root)
            store.claim_round("accepted-job")
            store.finish_job("accepted-job", "accepted")
            store.put("repair", "accepted-job", "retained")
            store.index_evidence(
                "binary-a",
                [("type:1", "type", {"declaration": "one"})],
                [("f", "type:1", "references")],
            )
            store.index_evidence(
                "binary-b",
                [("type:1", "type", {"declaration": "two"})],
                [("f", "type:1", "references")],
            )
            store.close()
            store = ReconstructionStore(root)
            self.assertEqual(store.get("repair", "accepted-job"), "retained")
            self.assertEqual(
                store.context_records("binary-a", "f")[0]["declaration"], "one"
            )
            self.assertEqual(
                store.context_records("binary-b", "f")[0]["declaration"], "two"
            )
            self.assertEqual(
                store.connection.execute("SELECT rounds, status FROM jobs").fetchone(),
                (1, "accepted"),
            )
            store.close()

    def test_plan_only_retains_invalid_c_without_initializing_provider(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "binary"
            binary.write_bytes(b"fixture")

            def forbidden():
                raise AssertionError("plan-only attempted model work")

            with contextlib.redirect_stdout(io.StringIO()):
                Reconstructor(
                    FakeBackend({"0x1000": "int main(void) { return 0 }"}), None
                ).run(
                    str(binary),
                    str(root / "out"),
                    cache_dir=str(root / "cache"),
                    plan_only=True,
                    no_rename=False,
                    ai_factory=forbidden,
                )
            plan = json.loads((root / "out/REPAIR_PLAN.json").read_text())
            self.assertTrue(plan["plan_only"])
            self.assertEqual(plan["attempts_used"], 0)
            self.assertEqual(plan["selected_jobs"][0]["target"], "main")


@unittest.skipUnless(find_clang(), "Clang is required for AST integration")
class AccuracyTests(unittest.TestCase):
    def test_windows_headers_preserve_abi_and_explicit_pointer_widths(self):
        import subprocess

        definitions, mapping = type_namespace(
            [
                "typedef pointer32 ImageBaseOffset32;",
                "typedef short wchar_t;",
                "struct pe_record { ImageBaseOffset32 address; wchar_t symbol; unsigned long flags; };",
            ],
            [],
        )
        self.assertIn("wchar_t", mapping)
        for bits in (32, 64):
            with self.subTest(bits=bits), tempfile.TemporaryDirectory() as directory:
                info = {
                    **INFO,
                    "format": "Portable Executable (PE)",
                    "bits": bits,
                    "abi": {"pointer_size": bits // 8, "long_size": 4, "int_size": 4},
                }
                root = Path(directory)
                (root / "decompiler_intrinsics.h").write_text(
                    generate_intrinsics_header()
                )
                (root / "types.h").write_text(
                    ProjectWriter(str(root), info)._generate_types_header(
                        [], definitions
                    )
                )
                (root / "check.c").write_text(
                    '#include "types.h"\n'
                    f'_Static_assert(sizeof(void *) == {bits // 8}, "target pointer");\n'
                    '_Static_assert(sizeof(long) == 4, "Windows long");\n'
                    '_Static_assert(sizeof(wchar_t) == 2, "Windows wchar_t");\n'
                    '_Static_assert(sizeof(pointer32) == 4, "explicit 32-bit pointer");\n'
                    '_Static_assert(sizeof(pointer64) == 8, "explicit 64-bit pointer");\n'
                    '_Static_assert(__builtin_classify_type((pointer32)0) == 5, "pointer semantics");\n'
                    '_Static_assert(__builtin_classify_type((pointer64)0) == 5, "pointer semantics");\n'
                    '_Static_assert(sizeof(struct pe_record) == 12, "PE layout");\n'
                    '_Static_assert(offsetof(struct pe_record, flags) == 8, "field offset");\n'
                    + rewrite_type_names(
                        '_Static_assert((wchar_t)-1 < 0, "recovered signedness");\n'
                        "wchar_t read_symbol(struct pe_record *value) { return value->symbol; }\n",
                        mapping,
                    )
                )
                result = subprocess.run(
                    [
                        find_clang(),
                        *compiler_flags(info, clang=True),
                        str(root / "check.c"),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_bad_function_does_not_hide_a_valid_neighbor_or_stop_diagnostics(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            errors = "\n".join(f"missing_{index}();" for index in range(30))
            (root / "fixture.c").write_text(
                f"void broken(void) {{\n{errors}\n}}\nint f(void) {{return 7;}}"
            )
            facts = source_facts(root, INFO)["functions"]
            self.assertFalse(facts["broken"]["function_valid"])
            self.assertTrue(facts["f"]["function_valid"])
            self.assertFalse(facts["f"]["translation_unit_valid"])
            checked = compare_function(
                facts["f"],
                {
                    "origin": "fixture",
                    "confirmed_return": {"has_value": True, "constant": 7},
                },
                {},
            )
            self.assertTrue(
                any(
                    item["property"] == "return_constant" and item["status"] == "pass"
                    for item in checked
                )
            )

    def test_integer_casts_are_evaluated_before_comparing_constants(self):
        for expression, expected in (
            ("(unsigned char)256", 0),
            ("-(unsigned char)256", 0),
            ("-1u", 4294967295),
        ):
            with self.subTest(expression=expression):
                checked = compare_function(
                    self.facts(f"unsigned int f(void) {{ return {expression}; }}"),
                    {
                        "origin": "fixture",
                        "confirmed_return": {"has_value": True, "constant": expected},
                    },
                    {},
                )
                self.assertFalse(any(item["status"] == "mismatch" for item in checked))
                self.assertTrue(
                    any(
                        item["property"] == "return_constant"
                        and item["status"] == "pass"
                        for item in checked
                    )
                )

    def test_unsupported_conversions_and_integer_addresses_are_unknown(self):
        checked = compare_function(
            self.facts("int f(void) { return (int)(float)16777217; }"),
            {
                "origin": "fixture",
                "confirmed_return": {"has_value": True, "constant": 16777216},
            },
            {},
        )
        self.assertTrue(
            any(
                item["property"] == "return_constant" and item["status"] == "unknown"
                for item in checked
            )
        )
        packet = {
            "origin": "fixture",
            "confirmed_memory": [{"base": "p", "offset": 8, "size": 4}],
        }
        for code, status in (
            ("int f(int *p) { return *(p + 2); }", "pass"),
            ("int f(unsigned long p) { return *((int *)(p + 8)); }", "unknown"),
        ):
            with self.subTest(code=code):
                checked = compare_function(self.facts(code), packet, {})
                self.assertTrue(
                    any(
                        item["property"] == "memory_access" and item["status"] == status
                        for item in checked
                    )
                )
                self.assertFalse(any(item["status"] == "mismatch" for item in checked))

    def test_arm_headers_keep_callback_and_value_member_dependencies(self):
        import subprocess

        declarations = [
            "typedef struct child child;",
            "typedef struct parent parent;",
            "typedef struct stat stat;",
            "struct stat { unsigned long size; };",
            "struct parent { struct child value; };",
            "struct child { unsigned int size; };",
            "typedef void (notify)(child *, int);",
            "struct callbacks { notify *ready; };",
        ]
        types, mapping = type_namespace(declarations, [{"name": "stat"}])
        self.assertIn("stat", mapping)
        ordered = order_type_declarations(types)
        self.assertLess(
            ordered.index("struct child { unsigned int size; };"),
            ordered.index("struct parent { struct child value; };"),
        )
        info = {
            **INFO,
            "architecture": "ARM",
            "bits": 32,
            "abi": {"pointer_size": 4, "long_size": 4, "int_size": 4},
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "decompiler_intrinsics.h").write_text(generate_intrinsics_header())
            (root / "types.h").write_text(
                ProjectWriter(str(root), info)._generate_types_header(
                    [
                        {
                            "name": "stat",
                            "signature": "int stat(char *, struct stat *)",
                            "signature_source": "ANALYSIS",
                        }
                    ],
                    types,
                )
            )
            (root / "check.c").write_text(
                '#include "types.h"\n_Static_assert(sizeof(void *) == 4, "pointer");\n_Static_assert(sizeof(struct stat) == 4, "long");\n_Static_assert(sizeof(struct parent)==4, "field");'
            )
            result = subprocess.run(
                [
                    find_clang(),
                    *compiler_flags(info, clang=True),
                    str(root / "check.c"),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_type_directives_preserve_packing_and_trailing_constants(self):
        import subprocess

        definitions = dedupe_type_definitions(
            split_type_definitions(
                "#pragma pack(push, 1)\n"
                "typedef struct first { char c; unsigned int i; } first;\n"
                "#pragma pack(pop)\n"
                "typedef struct normal { char c; unsigned int i; } normal;\n"
                "#pragma pack(push, 1)\n"
                "typedef struct second { char c; unsigned int i; } second;\n"
                "#pragma pack(pop)\n"
                "#define TRAILING_VALUE 7\n"
                "/* end of native types */"
            )
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "decompiler_intrinsics.h").write_text(generate_intrinsics_header())
            (root / "types.h").write_text(
                ProjectWriter(str(root), INFO)._generate_types_header([], definitions)
            )
            (root / "check.c").write_text(
                '#include "types.h"\n'
                '_Static_assert(sizeof(first) == 5, "first packed layout");\n'
                '_Static_assert(sizeof(second) == 5, "second packed layout");\n'
                '_Static_assert(sizeof(normal) == 8, "natural layout");\n'
                '_Static_assert(TRAILING_VALUE == 7, "trailing macro");\n'
                "struct after { char c; unsigned int i; };\n"
                '_Static_assert(sizeof(struct after) == 8, "packing restored");\n'
            )
            result = subprocess.run(
                [
                    find_clang(),
                    *compiler_flags(INFO, clang=True),
                    str(root / "check.c"),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)

    def facts(self, code):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "fixture.c").write_text(
                "extern void sink_a(); extern void sink_b();\n" + code
            )
            return source_facts(root, INFO)["functions"]["f"]

    def test_negative_controls_are_detected_and_ambiguous_evidence_stays_unknown(self):
        packet = {
            "origin": "fixture-instruction-evidence",
            "calls": [
                {
                    "site": "0x1004",
                    "target": "0x2000",
                    "name": "sink_a",
                    "kind": "direct",
                    "certainty": "confirmed",
                    "source_token": "sink_a",
                    "high_pcode_present": True,
                    "confirmed_arguments": {"arity": 2, "constants": [None, 16]},
                }
            ],
            "confirmed_return": {"has_value": True, "constant": 7},
            "confirmed_memory": [{"base": "p", "offset": 8, "size": 1}],
        }
        original = "int f(char *p) { sink_a(p,16); p[8] = 1; return 7; }"
        cases = [
            (original, False),
            (original.replace("sink_a", "sink_b"), True),
            (original.replace("p,16", "p,4"), True),
            (original.replace("p,16", "p"), True),
            (original.replace("sink_a(p,16);", ""), True),
            (original.replace("p[8]", "p[16]"), True),
            (original.replace("p[8]", "*((int *)(p+8))"), True),
            (original.replace("return 7", "return 8"), True),
        ]
        for code, mismatch in cases:
            with self.subTest(code=code):
                checks = compare_function(
                    self.facts(code), packet, {"0x2000": "sink_a"}
                )
                self.assertEqual(
                    any(item["status"] == "mismatch" for item in checks), mismatch
                )
        inconclusive = {
            "origin": "fixture",
            "calls": [{**packet["calls"][0], "source_token": None}],
        }
        checks = compare_function(
            self.facts(original.replace("sink_a", "sink_b")), inconclusive, {}
        )
        self.assertFalse(any(item["status"] == "mismatch" for item in checks))
        self.assertTrue(any(item["status"] == "unknown" for item in checks))
        duplicated = self.facts(
            "int f(char *p) { if(p) sink_a(p,16); else sink_a(p,16); p[8]=1; return 7; }"
        )
        checks = compare_function(duplicated, packet, {"0x2000": "sink_a"})
        self.assertFalse(any(item["status"] == "mismatch" for item in checks))
        self.assertTrue(
            any(
                item["property"] == "call_target" and item["status"] == "unknown"
                for item in checks
            )
        )

    def test_qualified_external_calls_use_only_unique_import_identity(self):
        native_call = {
            "site": "0x1004",
            "target": "0x39",
            "name": "~facet",
            "resolved_name": "~facet",
            "external": True,
            "kind": "direct",
            "certainty": "confirmed",
            "source_token": "~facet",
            "high_il_present": True,
        }
        packet = {"origin": "fixture", "calls": [native_call]}
        names = RenameMap()
        names.add_function_rename("f", "f")
        bodies = {"f": {"address": "0x1000", "evidence": packet}}
        canonical = "ghidra_import_std__facet_destructor"

        def check(code, imports):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "fixture.c").write_text(
                    f"extern void {canonical}(void);\n{code}"
                )
                ast = source_facts(root, INFO)
            report = quality_report(
                bodies, names, ast, {}, {"functions": [], "imports": imports}
            )
            return [
                item
                for item in report["functions"][0]["checks"]
                if item["property"] == "call_target"
            ][0]

        imported = [{"name": "~facet", "c_name": canonical}]
        self.assertEqual(
            check(f"void f(void) {{ {canonical}(); }}", imported)["status"],
            "pass",
        )
        self.assertEqual(
            check("void f(void) { }", imported)["status"],
            "mismatch",
        )
        ambiguous = [*imported, {"name": "~facet", "c_name": "other_facet"}]
        self.assertEqual(
            check(f"void f(void) {{ {canonical}(); }}", ambiguous)["status"],
            "unknown",
        )

    def test_removed_return_value_is_detected_without_guessing_a_replacement(self):
        checks = compare_function(
            self.facts("void f(void) { return; }"),
            {"origin": "fixture", "confirmed_return": {"has_value": True}, "calls": []},
            {},
        )
        self.assertTrue(
            any(
                item["property"] == "return_value" and item["status"] == "mismatch"
                for item in checks
            )
        )

    def test_quality_gate_and_stale_report(self):
        class EvidenceFixture(FakeBackend):
            def get_function_evidence(self, address, normalized=False):
                return {
                    "origin": "fixture",
                    "address": address,
                    "confirmed_return": {"has_value": True, "constant": 7},
                }

            def get_type_layouts(self):
                return {}

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "binary"
            binary.write_bytes(b"fixture")
            with contextlib.redirect_stdout(io.StringIO()):
                result = Reconstructor(EvidenceFixture(), None).run(
                    str(binary),
                    str(root / "out"),
                    cache_dir=str(root / "cache"),
                    max_llm_calls=0,
                )
            self.assertFalse(result)
            manifest = json.loads((root / "out/MANIFEST.json").read_text())
            self.assertTrue(manifest["coverage"]["complete"])
            self.assertEqual(manifest["quality"]["summary"]["mismatch"], 1)
            with self.assertRaisesRegex(PackagingError, "behavioral mismatches"):
                validate_upload(str(root / "out"))
            with contextlib.redirect_stdout(io.StringIO()):
                validate_upload(str(root / "out"), allow_partial=True)
            (root / "out/QUALITY_REPORT.json").write_text("{}")
            with self.assertRaises(PackagingError):
                validate_upload(str(root / "out"))

    def test_ast_cache_skips_compiler_and_header_change_invalidates(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "fixture.c").write_text(
                '#include "types.h"\nint f(void){return VALUE;}'
            )
            header = root / "types.h"
            header.write_text("#define VALUE 7\n")
            store = ReconstructionStore(str(root / "cache"))
            first = source_facts(root, INFO, store)
            with patch(
                "clawmark.validation.source_evidence.subprocess.run",
                side_effect=AssertionError("unexpected compiler invocation"),
            ):
                self.assertEqual(first, source_facts(root, INFO, store))
            header.write_text("#define VALUE 8\n")
            self.assertEqual(
                source_facts(root, INFO, store)["functions"]["f"]["returns"][0][
                    "constant"
                ],
                8,
            )
            store.close()


if __name__ == "__main__":
    unittest.main()
