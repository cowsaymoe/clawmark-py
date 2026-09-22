"""Contracts for the backend comparison's independent measurement helpers."""

import unittest
import json
from pathlib import Path
import tempfile
from unittest.mock import patch

from benchmarks.compare_backends import c_calls, recovery_counts, score_accuracy
from benchmarks.benchmark_fidelity import score_properties
from clawmark.validation.source_evidence import source_facts


class ComparisonTests(unittest.TestCase):
    def test_strict_scoring_uses_the_exported_target_abi(self):
        # MANIFEST.json deliberately omits ABI detail. Missing TARGET.json's
        # freestanding flags makes Clang reject every function via a non-host
        # main declaration, even when the tested function has a valid AST.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            out = root / "project"
            (out / "src").mkdir(parents=True)
            (out / "include").mkdir()
            code = "int main(unsigned int count, long args) { return 0; }"
            (out / "include/functions.h").write_text(
                "int main(unsigned int count, long args);\n"
            )
            (out / "src/main.c").write_text(
                '#include "../include/functions.h"\n\n/* Original: main @ 0x401000 */\n'
                + code
                + "\n"
            )
            binary = {
                "architecture": "x86",
                "bits": 64,
                "format": "elf",
                "image_base": "0x400000",
            }
            (out / "TARGET.json").write_text(
                json.dumps(
                    {
                        **binary,
                        "abi": {"pointer_size": 8, "int_size": 4, "long_size": 8},
                    }
                )
            )
            (out / "MANIFEST.json").write_text(
                json.dumps(
                    {
                        "binary": binary,
                        "functions": [
                            {
                                "address": "0x401000",
                                "emitted_name": "main",
                                "source_file": "src/main.c",
                                "start_line": 4,
                                "end_line": 4,
                                "disposition": "emitted",
                            }
                        ],
                    }
                )
            )
            oracle = root / "oracle.json"
            oracle.write_text(
                json.dumps(
                    {
                        "functions": {"0x401000": {"name": "main"}},
                        "text_range": [0x401000, 0x401010],
                        "all_text_entries": ["0x401000"],
                        "direct_edges": [],
                        "sink_edges": [],
                    }
                )
            )
            facts = {
                "functions": [
                    {"name": "main", "original_name": "main", "address": "0x401000"}
                ],
                "call_graph": {"main": []},
                "bodies": {"main": {"code": code}},
            }
            with patch(
                "benchmarks.compare_backends.extracted_facts", return_value=facts
            ):
                result = score_accuracy(out, root / "cache", str(oracle))
            self.assertEqual(
                result["strict_compiler_functions"], {"passed": 1, "total": 1}
            )

    def test_calls_keep_arguments_but_ignore_comments_and_function_definition(self):
        code = """int example(char *input) {
            /* free(input); */
            printf("text, with free(input)", input);
            return malloc(sizeof(int) * (count + nested(2, 3)));
        }"""
        calls = c_calls(code)
        self.assertEqual(
            calls,
            [
                ("printf", ['"text, with free(input)"', "input"]),
                ("malloc", ["sizeof(int) * (count + nested(2, 3))"]),
                ("nested", ["2", "3"]),
            ],
        )

    def test_single_format_argument_is_distinguished_from_safe_two_argument_call(self):
        calls = c_calls('int f(char *p) { printf(p); return printf("%s", p); }')
        self.assertEqual([len(arguments) for _, arguments in calls], [1, 2])

    def test_parenthesized_and_dereferenced_named_calls_preserve_arguments(self):
        code = """void f(char *p) {
            (*printf)();
            (printf)(p);
            return (*malloc)(count * width);
        }"""
        self.assertEqual(
            c_calls(code),
            [("printf", []), ("printf", ["p"]), ("malloc", ["count * width"])],
        )

    def test_call_edges_count_missing_and_spurious_targets(self):
        result = recovery_counts({("a", "b"), ("a", "c")}, {("a", "b"), ("a", "d")})
        self.assertEqual(result["recall"], 0.5)
        self.assertEqual(result["precision"], 0.5)
        self.assertEqual(result["missing"], [("a", "c")])
        self.assertEqual(result["extra"], [("a", "d")])

    def test_raw_radare_symbol_spellings_are_kept_for_address_oracle_matching(self):
        self.assertEqual(
            c_calls("void f() { fcn.00401176(p); sym.bench_copy(p, n); }"),
            [("fcn.00401176", ["p"]), ("sym.bench_copy", ["p", "n"])],
        )

    def test_empty_measurements_are_unknown_rates(self):
        result = recovery_counts(set(), set())
        self.assertIsNone(result["recall"])
        self.assertIsNone(result["precision"])

    def test_cross_target_properties_detect_changes_and_keep_unknowns(self):
        info = {
            "architecture": "arm",
            "bits": 32,
            "format": "elf",
            "endianness": "little",
            "abi": {"pointer_size": 4, "int_size": 4, "long_size": 4},
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "include").mkdir()
            (root / "include/types.h").write_text(
                "struct record { unsigned int id; unsigned char mode; unsigned char padding[3]; unsigned int length; };"
            )
            (root / "fixture.c").write_text("""#include "types.h"
#include <stdbool.h>
unsigned int constant_value(void) { return 7; }
unsigned int changed_constant(void) { return 8; }
unsigned int unsigned_limit(unsigned int n) { return n <= 0xfffffff8U; }
bool signed_limit(int n) { return n < -7; }
int changed_predicate(unsigned int n) { return n < -7; }
unsigned char byte_offset(volatile unsigned char *p) { return p[13]; }
unsigned int word_offset(volatile unsigned int *p) { return p[2]; }
unsigned int changed_offset(volatile unsigned int *p) { return p[8]; }
void record_write(volatile struct record *p, unsigned int n) { p->length = n; p->mode = 0xa5; }
unsigned int invoke(unsigned int (*f)(void)) { return f(); }
""")
            facts = source_facts(root, info)["functions"]
        for name in (
            "constant_value",
            "unsigned_limit",
            "signed_limit",
            "byte_offset",
            "word_offset",
            "record_write",
            "invoke",
        ):
            with self.subTest(name=name):
                self.assertEqual(
                    score_properties(name, facts[name], {})[0]["status"], "retained"
                )
        for original, changed in [
            ("constant_value", "changed_constant"),
            ("signed_limit", "changed_predicate"),
            ("word_offset", "changed_offset"),
        ]:
            self.assertEqual(
                score_properties(original, facts[changed], {})[0]["status"], "changed"
            )
        self.assertEqual(
            score_properties("constant_value", {}, {})[0]["status"], "unknown"
        )
        self.assertEqual(len(score_properties("entry", {}, {})), 7)


if __name__ == "__main__":
    unittest.main()
