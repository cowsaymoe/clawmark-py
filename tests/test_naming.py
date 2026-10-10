"""Offline contracts for batched naming, cache reuse, and CLI defaults."""

import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from clawmark import cli
from clawmark.llm.analyzer import AIAnalyzer
from clawmark.llm.provider import ClaudeCodeProvider, CodexProvider
from clawmark.llm.runtime import Completion, PromptLimits, RequestLedger
from clawmark.reconstruction.naming import NamingLimits, NamingPass, naming_variables
from clawmark.reconstruction.store import ReconstructionStore
from clawmark.reconstruction.writer import Reconstructor, RenameMap
from clawmark.validation.upload import validate_upload
from tests.support import FakeBackend


def request_functions(request):
    return json.loads(request["messages"][0]["content"].rsplit("\n\n", 1)[1])[
        "functions"
    ]


def naming_response(functions):
    return {
        "functions": [
            {
                "id": item["id"],
                "function_name": "process_" + item["name"]
                if item["rename_function"]
                else None,
                "variables": [
                    {"old_name": name, "new_name": "value_" + name}
                    for name in item["variables"]
                ],
            }
            for item in functions
        ]
    }


class NamingProvider:
    def __init__(self, respond=naming_response):
        self.respond = respond
        self.calls = []

    def chat(self, **request):
        self.calls.append(request)
        return Completion(
            json.dumps(self.respond(request_functions(request))),
            input_tokens=100,
            output_tokens=50,
        )


class NamingTests(unittest.TestCase):
    def test_ghidra_void_object_and_deep_pointer_temporaries_are_batched(self):
        body = (
            "void func_00002000(void) { void *pvVar1; long poVar2; "
            "long pXVar3; long pppppppuVar4; long apvStack_10[2]; "
            "long myVariable1; long meaningful_name; }"
        )
        expected = {"pvVar1", "poVar2", "pXVar3", "pppppppuVar4", "apvStack_10"}
        self.assertEqual(set(naming_variables(body)), expected)
        _, summary, _, bodies, provider, _ = self.run_naming(
            {"fcn.00002000": {"address": "0x2000", "code": body}}
        )
        self.assertEqual(len(provider.calls), 1)
        self.assertEqual(
            set(request_functions(provider.calls[0])[0]["variables"]), expected
        )
        self.assertEqual(summary["variables_renamed"], len(expected))
        for variable in expected:
            self.assertIn("value_" + variable, bodies["fcn.00002000"]["renamed_code"])

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="clawmark-naming-")
        self.root = Path(self.temporary.name)
        self.store = ReconstructionStore(str(self.root / "cache"))

    def tearDown(self):
        self.store.close()
        self.temporary.cleanup()

    @staticmethod
    def bodies(count=3, tail=""):
        return {
            f"fcn.{address:08x}": {
                "address": hex(address),
                "code": f"int func_{address:08x}(int param_1) {{ {tail} return param_1 + 1; }}",
            }
            for address in range(0x2000, 0x2000 + count)
        }

    def run_naming(
        self,
        bodies=None,
        provider=None,
        *,
        budget=100,
        workers=1,
        limits=None,
        prompt_limits=None,
        factory=None,
        request_missing=True,
    ):
        bodies = bodies if bodies is not None else self.bodies()
        names = RenameMap()
        names.reserve_function_names(bodies)
        Reconstructor._backfill_renames(bodies, names)
        for body in bodies.values():
            body["renamed_code"] = names.apply_function_renames(body["code"])
        provider = provider or NamingProvider()
        prompt_limits = prompt_limits or PromptLimits()
        ledger = RequestLedger(budget)
        ai = AIAnalyzer(
            model_name="fixture-model",
            provider=provider,
            ledger=ledger,
            prompt_limits=prompt_limits,
        )
        naming = NamingPass(
            store=self.store,
            extraction_key="fixture",
            model_identity={"provider": "fixture", "model": "fixture-model"},
            prompt_limits=prompt_limits,
            naming_limits=limits or NamingLimits(),
            ledger=ledger,
            analyzer=factory or (lambda: ai),
        )
        with contextlib.redirect_stdout(io.StringIO()):
            summary = naming.run(
                bodies,
                names,
                {"binary_info": {}},
                list(bodies),
                workers,
                request_missing=request_missing,
            )
        return naming, summary, names, bodies, provider, ledger

    def test_function_and_variable_names_share_one_request_and_reach_valid_c(self):
        binary = self.root / "fixture.bin"
        binary.write_bytes(b"static fixture")
        output = self.root / "out"
        provider = NamingProvider()
        codes = {
            "0x2000": 'int func_00002000(int param_1) { const char *pcVar1 = "param_1"; return func_00002001(param_1); }',
            "0x2001": "int func_00002001(int param_1) { int iVar1 = param_1 + 1; return iVar1; }",
        }
        with contextlib.redirect_stdout(io.StringIO()):
            complete = Reconstructor(
                FakeBackend(codes),
                AIAnalyzer(model_name="fixture-model", provider=provider),
            ).run(
                str(binary),
                str(output),
                cache_dir=str(self.root / "pipeline-cache"),
                no_rewrite=True,
                max_llm_calls=1,
            )
        self.assertTrue(complete)
        self.assertEqual(len(provider.calls), 1)
        self.assertEqual(len(request_functions(provider.calls[0])), 2)
        manifest = json.loads((output / "MANIFEST.json").read_text())
        self.assertTrue(manifest["ai_renaming_enabled"])
        self.assertEqual(manifest["naming"]["functions_renamed"], 2)
        self.assertEqual(manifest["naming"]["variables_renamed"], 4)
        self.assertEqual(manifest["naming"]["unprocessed_functions"], 0)
        self.assertEqual(manifest["validation"]["parse_errors"], 0)
        source = "\n".join(path.read_text() for path in (output / "src").glob("*.c"))
        self.assertIn("process_func_00002001(value_param_1)", source)
        self.assertIn('"param_1"', source)
        self.assertIn("return value_iVar1", source)
        self.assertTrue(all(item["renamed_by_ai"] for item in manifest["functions"]))
        validate_upload(str(output), require_naming=True)

    def test_native_main_role_gets_first_batch_under_a_small_budget(self):
        bodies = self.bodies()
        bodies["fcn.00002002"]["native_role"] = {"role": "main"}
        _, summary, _, _, provider, _ = self.run_naming(
            bodies, budget=1, limits=NamingLimits(batch_functions=1)
        )
        self.assertEqual(summary["reviewed_functions"], 1)
        self.assertEqual(request_functions(provider.calls[0])[0]["id"], "fcn.00002002")

    def test_expired_cli_login_is_visible_and_resume_names_the_same_output(self):
        binary = self.root / "fixture.bin"
        binary.write_bytes(b"static fixture")
        output = self.root / "out"
        backend = FakeBackend(
            {
                "0x2000": "int func_00002000(int param_1) { return func_00002001(param_1); }",
                "0x2001": "int func_00002001(int param_1) { return param_1 + 1; }",
            }
        )
        with patch("clawmark.llm.provider.shutil.which", return_value="/fake/claude"):
            provider = ClaudeCodeProvider()
        self.addCleanup(provider._workspace.cleanup)
        ai = AIAnalyzer(model_name="fixture-model", provider=provider)
        reconstruction = Reconstructor(backend, ai)
        expired = SimpleNamespace(
            stdout=json.dumps(
                {
                    "is_error": True,
                    "result": "Failed to authenticate: OAuth session expired and could not be refreshed; private-token-123",
                }
            )
        )
        console = io.StringIO()
        with (
            contextlib.redirect_stdout(console),
            patch.object(provider, "_run", return_value=expired) as process,
        ):
            complete = reconstruction.run(
                str(binary),
                str(output),
                cache_dir=str(self.root / "pipeline-cache"),
                no_rewrite=True,
            )
        self.assertTrue(complete)  # Native code remains usable when naming fails.
        self.assertEqual(process.call_count, 1)
        metrics = json.loads((output / "RECONSTRUCTION_METRICS.json").read_text())
        manifest = json.loads((output / "MANIFEST.json").read_text())
        self.assertEqual(metrics["attempts"], 1)
        self.assertEqual(manifest["naming"]["functions_renamed"], 0)
        self.assertEqual(manifest["naming"]["unprocessed_functions"], 2)
        from clawmark.zeropath import PackagingError

        for allow_partial in (False, True):
            with self.assertRaisesRegex(
                PackagingError, "required function/variable naming"
            ):
                validate_upload(
                    str(output), allow_partial=allow_partial, require_naming=True
                )
        with (
            patch("clawmark.cli.zeropath_client.scan") as scan,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertFalse(
                cli.ClawMarkAnalyzer().upload_project(str(output), require_naming=True)
            )
            scan.assert_not_called()
        for text in (
            console.getvalue(),
            (output / "RECONSTRUCTION_REPORT.md").read_text(),
            json.dumps(metrics),
            json.dumps(manifest),
        ):
            self.assertIn("claude auth login", text)
            self.assertNotIn("private-token-123", text)

        recovered = ai.provider = NamingProvider()
        with contextlib.redirect_stdout(io.StringIO()):
            complete = reconstruction.run(
                str(binary),
                str(output),
                cache_dir=str(self.root / "pipeline-cache"),
                no_rewrite=True,
                resume=True,
            )
        self.assertTrue(complete)
        self.assertEqual(backend.opens, 1)
        self.assertEqual(len(recovered.calls), 1)
        manifest = json.loads((output / "MANIFEST.json").read_text())
        self.assertEqual(manifest["naming"]["functions_renamed"], 2)
        self.assertEqual(manifest["naming"]["variables_renamed"], 2)
        source = "\n".join(path.read_text() for path in (output / "src").glob("*.c"))
        self.assertIn("process_func_00002001(value_param_1)", source)
        validate_upload(str(output), require_naming=True)

    def test_many_functions_and_locals_are_bundled(self):
        _, summary, _, _, provider, ledger = self.run_naming(self.bodies(130))
        self.assertEqual(
            [len(request_functions(call)) for call in provider.calls], [64, 64, 2]
        )
        self.assertEqual(ledger.snapshot()["attempts"], 3)
        self.assertEqual(summary["functions_renamed"], 130)
        self.assertEqual(summary["variables_renamed"], 130)
        for call in provider.calls:
            PromptLimits().check(call)

    def test_cached_decisions_survive_different_batches_and_only_changed_code_is_resent(
        self,
    ):
        self.run_naming(limits=NamingLimits(batch_functions=1))
        _, summary, _, bodies, provider, _ = self.run_naming(
            limits=NamingLimits(batch_functions=64)
        )
        self.assertEqual(summary["cached_functions"], 3)
        self.assertEqual(provider.calls, [])
        self.assertIn("value_param_1", bodies["fcn.00002000"]["renamed_code"])
        changed = self.bodies()
        changed["fcn.00002001"]["code"] = changed["fcn.00002001"]["code"].replace(
            "+ 1", "+ 2"
        )
        _, summary, _, _, provider, _ = self.run_naming(changed)
        self.assertEqual(summary["cached_functions"], 2)
        self.assertEqual(
            [item["id"] for item in request_functions(provider.calls[0])],
            ["fcn.00002001"],
        )

    def test_partial_response_does_not_permanently_cache_omitted_functions(self):
        partial = NamingProvider(lambda functions: naming_response(functions[:1]))
        _, first, _, _, _, _ = self.run_naming(provider=partial)
        self.assertEqual(first["reviewed_functions"], 1)
        self.assertEqual(first["unprocessed_functions"], 2)
        _, second, _, _, provider, _ = self.run_naming()
        self.assertEqual(second["cached_functions"], 1)
        self.assertEqual(len(request_functions(provider.calls[0])), 2)

    def test_zero_budget_reuses_cached_names_without_constructing_provider(self):
        factory = Mock(side_effect=AssertionError("zero budget created a provider"))
        _, cold, _, _, provider, _ = self.run_naming(budget=0, factory=factory)
        factory.assert_not_called()
        self.assertEqual(provider.calls, [])
        self.assertEqual(cold["unprocessed_functions"], 3)
        self.run_naming()
        _, summary, _, _, provider, _ = self.run_naming(budget=0, factory=factory)
        factory.assert_not_called()
        self.assertEqual(provider.calls, [])
        self.assertEqual(summary["cached_functions"], 3)

    def test_disabled_requests_restore_matching_cache_with_an_available_budget(self):
        self.run_naming(bodies=self.bodies(1))
        factory = Mock(
            side_effect=AssertionError("disabled requests created a provider")
        )
        _, summary, _, bodies, provider, ledger = self.run_naming(
            request_missing=False, factory=factory
        )
        factory.assert_not_called()
        self.assertEqual(provider.calls, [])
        self.assertEqual(ledger.snapshot()["attempts"], 0)
        self.assertEqual(summary["cached_functions"], 1)
        self.assertEqual(summary["functions_renamed"], 1)
        self.assertEqual(summary["variables_renamed"], 1)
        self.assertEqual(summary["unprocessed_functions"], 2)
        self.assertIn("value_param_1", bodies["fcn.00002000"]["renamed_code"])

    def test_interrupt_retains_dispatched_responses_for_a_zero_call_resume(self):
        def interrupt_after_response(active, **kwargs):
            for future in active:
                future.result(timeout=5)
            raise KeyboardInterrupt

        with patch(
            "clawmark.reconstruction.naming.wait", side_effect=interrupt_after_response
        ):
            with self.assertRaises(KeyboardInterrupt):
                self.run_naming()
        factory = Mock(
            side_effect=AssertionError("completed batch was requested again")
        )
        _, summary, _, _, provider, _ = self.run_naming(budget=0, factory=factory)
        factory.assert_not_called()
        self.assertEqual(provider.calls, [])
        self.assertEqual(summary["cached_functions"], 3)
        self.assertEqual(summary["unprocessed_functions"], 0)

    def test_shared_budget_caps_parallel_batches(self):
        _, summary, _, _, provider, ledger = self.run_naming(
            self.bodies(8), budget=2, workers=3, limits=NamingLimits(batch_functions=1)
        )
        self.assertEqual(len(provider.calls), 2)
        self.assertEqual(ledger.snapshot()["attempts"], 2)
        self.assertEqual(summary["functions_renamed"], 2)
        self.assertEqual(summary["variables_renamed"], 2)
        self.assertEqual(summary["unprocessed_functions"], 6)

    def test_interrupted_resume_records_reviews_without_replacing_export(self):
        binary, output = self.root / "fixture.bin", self.root / "export"
        binary.write_bytes(b"static fixture")
        cache = self.root / "pipeline-cache"
        provider = NamingProvider()
        backend = FakeBackend(
            {"0x2000": "int func_00002000(int param_1) { return param_1 + 1; }"}
        )

        def run(**options):
            with contextlib.redirect_stdout(io.StringIO()):
                return Reconstructor(
                    backend,
                    AIAnalyzer(model_name="fixture-model", provider=provider),
                ).run(str(binary), str(output), cache_dir=str(cache), **options)

        self.assertTrue(run(max_llm_calls=0))
        before = {
            str(path.relative_to(output)): path.read_bytes()
            for path in output.rglob("*")
            if path.is_file()
        }

        def interrupt_after_response(active, **kwargs):
            for future in active:
                future.result(timeout=5)
            raise KeyboardInterrupt

        with (
            patch(
                "clawmark.reconstruction.naming.wait",
                side_effect=interrupt_after_response,
            ),
            self.assertLogs("clawmark.reconstruction.pipeline", level="ERROR"),
        ):
            self.assertFalse(run(resume=True))
        self.assertEqual(
            before,
            {
                str(path.relative_to(output)): path.read_bytes()
                for path in output.rglob("*")
                if path.is_file()
            },
        )
        store = ReconstructionStore(str(cache))
        try:
            rows = store.connection.execute(
                "SELECT key FROM artifacts WHERE stage='metrics'"
            ).fetchall()
            interrupted = next(
                metrics
                for (key,) in rows
                if (metrics := store.get("metrics", key))["attempts"]
            )
            self.assertEqual(interrupted["attempts"], 1)
            self.assertEqual(interrupted["naming"]["reviewed_functions"], 1)
            self.assertEqual(interrupted["naming"]["unprocessed_functions"], 0)
            self.assertEqual(interrupted["naming"]["functions_renamed"], 0)
        finally:
            store.close()
        self.assertTrue(run(resume=True, max_llm_calls=0))
        self.assertEqual(len(provider.calls), 1)
        record = json.loads((output / "MANIFEST.json").read_text())
        self.assertEqual(record["naming"]["functions_renamed"], 1)

    def test_retry_spends_shared_budget_without_splitting_into_individual_jobs(self):
        attempts = []

        def respond(functions):
            attempts.append(functions)
            if len(attempts) == 1:
                raise ConnectionError("temporary fixture failure")
            return naming_response(functions)

        with patch("clawmark.llm.analyzer.time.sleep"):
            _, summary, _, _, provider, ledger = self.run_naming(
                provider=NamingProvider(respond), budget=2
            )
        self.assertEqual(len(provider.calls), 2)
        self.assertEqual([len(batch) for batch in attempts], [3, 3])
        self.assertEqual(ledger.snapshot()["attempts"], 2)
        self.assertEqual(summary["functions_renamed"], 3)
        self.assertEqual(summary["variables_renamed"], 3)

    def test_native_context_is_shared_without_losing_function_associations(self):
        record = {
            "kind": "import",
            "name": "read_record",
            "signature": "int read_record(char *buffer);",
        }
        functions = [
            {
                "id": str(index),
                "name": "func_1000",
                "rename_function": True,
                "variables": [],
                "code": "int func_1000(void) { return 0; }",
                "context": {
                    "abi": {"bits": 64},
                    "records": [record],
                    "omitted_records": index,
                },
            }
            for index in range(4)
        ]
        request = AIAnalyzer.symbol_naming_request(functions, "fixture-model")
        payload = json.loads(request["messages"][0]["content"].rsplit("\n\n", 1)[1])
        self.assertEqual(len(payload["native_context"]), 2)
        for index, item in enumerate(payload["functions"]):
            context = item["context"]
            self.assertEqual(payload["native_context"][context["abi"]]["bits"], 64)
            self.assertEqual(payload["native_context"][context["records"][0]], record)
            self.assertEqual(context["omitted_records"], index)
            self.assertEqual(item["code"], functions[index]["code"])
        self.assertIsInstance(functions[0]["context"]["abi"], dict)

    def test_complete_utf8_requests_include_schema_and_source(self):
        bodies = self.bodies(5, "/* " + "\u03bb" * 400 + " */")
        originals = {name: body["code"] for name, body in bodies.items()}
        limits = PromptLimits(request_bytes=5000)
        _, summary, _, _, provider, _ = self.run_naming(bodies, prompt_limits=limits)
        self.assertEqual(summary["reviewed_functions"], 5)
        self.assertGreater(len(provider.calls), 1)
        for request in provider.calls:
            limits.check(request)
            for item in request_functions(request):
                self.assertEqual(item["code"], originals[item["id"]])

    def test_oversized_function_is_retained_without_truncation_or_model_work(self):
        bodies = self.bodies(1, "/* " + "x" * 10000 + " */")
        _, summary, _, bodies, provider, _ = self.run_naming(
            bodies, prompt_limits=PromptLimits(request_bytes=4000)
        )
        self.assertEqual(provider.calls, [])
        self.assertEqual(summary["oversized_functions"], 1)
        self.assertEqual(summary["unprocessed_functions"], 1)
        self.assertIn("x" * 10000, next(iter(bodies.values()))["renamed_code"])

    def test_response_estimate_limits_variable_heavy_batches(self):
        tail = " ".join(f"int iVar{i} = {i};" for i in range(20))
        _, summary, _, _, provider, _ = self.run_naming(
            self.bodies(3, tail), limits=NamingLimits(output_tokens=900)
        )
        self.assertEqual(summary["reviewed_functions"], 3)
        self.assertEqual(len(provider.calls), 3)

    def test_original_symbols_keep_names_but_their_variables_are_still_eligible(self):
        bodies = {
            "parse_record": {
                "code": "int parse_record(int param_1) { return param_1; }",
                "address": "0x1000",
            }
        }
        _, summary, names, bodies, provider, _ = self.run_naming(bodies)
        self.assertFalse(request_functions(provider.calls[0])[0]["rename_function"])
        self.assertEqual(names.function_renames["parse_record"], "parse_record")
        self.assertEqual(summary["functions_renamed"], 0)
        self.assertIn("value_param_1", bodies["parse_record"]["renamed_code"])

    def test_function_proposals_cannot_capture_caller_locals(self):
        def respond(functions):
            response = naming_response(functions)
            for item in response["functions"]:
                item["function_name"] = "param_1"
                item["variables"] = []
            return response

        _, _, names, _, _, _ = self.run_naming(provider=NamingProvider(respond))
        self.assertNotIn("param_1", names.function_renames.values())
        self.assertEqual(len(set(names.function_renames.values())), 3)

    def test_no_rename_bypasses_provider_even_when_names_are_unknown(self):
        binary = self.root / "fixture.bin"
        binary.write_bytes(b"fixture")
        provider = NamingProvider()
        with contextlib.redirect_stdout(io.StringIO()):
            complete = Reconstructor(
                FakeBackend(
                    {"0x2000": "int func_00002000(int param_1) { return param_1; }"}
                ),
                AIAnalyzer(model_name="fixture-model", provider=provider),
            ).run(
                str(binary),
                str(self.root / "out"),
                cache_dir=str(self.root / "pipeline-cache"),
                no_rename=True,
                no_rewrite=True,
            )
        self.assertTrue(complete)
        self.assertEqual(provider.calls, [])

    def test_candidates_cover_ghidra_types_without_renaming_fields_or_literals(self):
        code = """int func_1000(int param_1) {
          char cVar1 = 'x'; long lVar2 = 3; int uVar3 = 4;
          const char *pcVar4 = "uVar99 param_8"; /* int iVar77; */
          return param_1 + cVar1 + lVar2 + object->uVar3;
        }"""
        self.assertEqual(
            naming_variables(code), ["cVar1", "lVar2", "param_1", "pcVar4"]
        )
        names = RenameMap()
        names.add_variable_renames("f", {"uVar3": "value"})
        result = names.apply_variable_renames(
            'int uVar3; x->uVar3 + x.uVar3 + uVar3; "uVar3"', "f"
        )
        self.assertEqual(result, 'int value; x->uVar3 + x.uVar3 + value; "uVar3"')

    def test_untrusted_results_are_allowlisted_per_function(self):
        functions = [
            {
                "id": "a",
                "name": "func_1000",
                "rename_function": True,
                "variables": ["param_1"],
            },
            {
                "id": "b",
                "name": "parse_record",
                "rename_function": False,
                "variables": ["iVar1"],
            },
        ]
        parsed = {
            "functions": [
                {
                    "id": "a",
                    "function_name": "for",
                    "variables": [
                        {"old_name": "param_1", "new_name": "length"},
                        {"old_name": "iVar1", "new_name": "wrong_scope"},
                    ],
                },
                {
                    "id": "b",
                    "function_name": "overwrite_symbol",
                    "variables": [{"old_name": "iVar1", "new_name": "offset"}],
                },
                {"id": "unknown", "function_name": "fake", "variables": []},
            ]
        }
        checked = AIAnalyzer.validated_symbol_names(parsed, functions)
        self.assertEqual(
            checked,
            {
                "a": {"function_name": None, "variables": {"param_1": "length"}},
                "b": {"function_name": None, "variables": {"iVar1": "offset"}},
            },
        )
        parsed["functions"].append(parsed["functions"][0])
        self.assertNotIn("a", AIAnalyzer.validated_symbol_names(parsed, functions))


class CliNamingTests(unittest.TestCase):
    def test_claude_and_codex_process_the_whole_batch_in_one_invocation(self):
        functions = [
            {
                "id": str(index),
                "name": f"func_{index:04x}",
                "rename_function": True,
                "variables": ["param_1", "iVar1"],
                "code": f"int func_{index:04x}(int param_1) {{ int iVar1 = param_1; return iVar1; }}",
                "context": {},
            }
            for index in range(4)
        ]
        for provider_class in (ClaudeCodeProvider, CodexProvider):
            with self.subTest(provider=provider_class.__name__):
                response = naming_response(functions)

                def run(argv, **kwargs):
                    packet = json.loads(kwargs["input"].rsplit("\n\n", 1)[1])
                    self.assertEqual(packet["functions"], functions)
                    self.assertNotEqual(Path(kwargs["cwd"]), Path.cwd())
                    if "--output-schema" in argv:
                        schema = json.loads(
                            Path(argv[argv.index("--output-schema") + 1]).read_text()
                        )
                        self.assertFalse(
                            schema["properties"]["functions"]["items"][
                                "additionalProperties"
                            ]
                        )
                        Path(argv[argv.index("--output-last-message") + 1]).write_text(
                            json.dumps(response)
                        )
                        stdout = '{"type":"turn.completed","usage":{"input_tokens":100,"output_tokens":50}}'
                    else:
                        schema = json.loads(argv[argv.index("--json-schema") + 1])
                        self.assertIn("functions", schema["properties"])
                        stdout = json.dumps(
                            {
                                "structured_output": response,
                                "usage": {"input_tokens": 100, "output_tokens": 50},
                            }
                        )
                    return SimpleNamespace(returncode=0, stdout=stdout, stderr="")

                with (
                    patch(
                        "clawmark.llm.provider.shutil.which", return_value="/fake/cli"
                    ),
                    patch(
                        "clawmark.llm.provider.subprocess.run", side_effect=run
                    ) as process,
                ):
                    provider = provider_class()
                    try:
                        ai = AIAnalyzer(
                            model_name="configured-model", provider=provider
                        )
                        result = ai.rename_symbols_batch(functions, raise_errors=True)
                    finally:
                        provider._workspace.cleanup()
                self.assertEqual(process.call_count, 1)
                self.assertEqual(len(result), 4)
                self.assertTrue(
                    all(len(item["variables"]) == 2 for item in result.values())
                )

    def test_cli_naming_defaults_and_opt_out(self):
        for command, method in (
            ("scan", "scan_binary"),
            ("reconstruct", "reconstruct_binary"),
        ):
            for options, disabled in (
                ([], False),
                (["--no-rename"], True),
                (["--rename"], False),
            ):
                with (
                    self.subTest(command=command, options=options),
                    patch("sys.argv", ["clawmark", command, "sample", *options]),
                    patch("clawmark.cli.load_dotenv"),
                    patch("clawmark.cli.ClawMarkAnalyzer") as analyzer,
                ):
                    with self.assertRaises(SystemExit) as stopped:
                        cli.main()
                    self.assertEqual(stopped.exception.code, 0)
                    self.assertEqual(
                        getattr(analyzer.return_value, method).call_args.kwargs[
                            "no_rename"
                        ],
                        disabled,
                    )

    def test_cli_can_require_naming_for_scan_and_existing_project_upload(self):
        for command, method in (("scan", "scan_binary"), ("upload", "upload_project")):
            with (
                self.subTest(command=command),
                patch("sys.argv", ["clawmark", command, "sample", "--require-naming"]),
                patch("clawmark.cli.load_dotenv"),
                patch("clawmark.cli.ClawMarkAnalyzer") as analyzer,
            ):
                with self.assertRaises(SystemExit) as stopped:
                    cli.main()
                self.assertEqual(stopped.exception.code, 0)
                self.assertTrue(
                    getattr(analyzer.return_value, method).call_args.kwargs[
                        "require_naming"
                    ]
                )
        with self.assertRaisesRegex(ValueError, "conflicts with --no-rename"):
            cli.ClawMarkAnalyzer().scan_binary(
                "unused", require_naming=True, no_rename=True
            )

    def test_scan_and_reconstruct_share_default_output_and_respect_explicit_output(
        self,
    ):
        analyzer = cli.ClawMarkAnalyzer()
        expected = os.path.join("output", "sample_reconstructed")
        with (
            patch.object(
                analyzer, "reconstruct_binary", return_value=True
            ) as reconstruct,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertTrue(analyzer.scan_binary("samples/sample.exe", no_upload=True))
            self.assertEqual(reconstruct.call_args.args[1], expected)
            self.assertFalse(reconstruct.call_args.args[3])
        with (
            patch("clawmark.backends.ghidra.GhidraBackend"),
            patch("clawmark.cli.Reconstructor") as reconstructor,
        ):
            analyzer.reconstruct_binary("samples/sample.exe")
            self.assertEqual(
                reconstructor.return_value.run.call_args.kwargs["output_dir"], expected
            )
            self.assertFalse(
                reconstructor.return_value.run.call_args.kwargs["no_rename"]
            )
            analyzer.reconstruct_binary(
                "samples/sample.exe", output_dir="chosen-directory"
            )
            self.assertEqual(
                reconstructor.return_value.run.call_args.kwargs["output_dir"],
                "chosen-directory",
            )


if __name__ == "__main__":
    unittest.main()
