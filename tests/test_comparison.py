"""Contracts for the backend comparison's independent measurement helpers."""

import unittest

from benchmarks.compare_backends import c_calls, recovery_counts


class ComparisonTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
