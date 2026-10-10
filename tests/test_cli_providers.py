"""CLI transport regressions using recorded response shapes, without model calls."""

import json
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from clawmark.llm.analyzer import AIAnalyzer
from clawmark.llm.provider import ClaudeCodeProvider, CodexProvider, ProviderRefusal
from clawmark.llm.runtime import (
    ProviderAuthenticationError,
    ProviderConfigurationError,
    ProviderModelError,
    ProviderRequestFailed,
    RequestLedger,
)


class CodexConfigurationTests(unittest.TestCase):
    def test_environment_overrides_reach_codex_without_changing_transport(self):
        messages = [{"role": "user", "content": "Return an empty function list."}]
        for effort, program in (
            ("max", "daybreak_blue"),
            ("high", "standard"),
            ("", ""),
        ):
            with (
                self.subTest(effort=effort, program=program),
                patch.dict(
                    os.environ,
                    CODEX_REASONING_EFFORT=effort,
                    CODEX_CYBER_ACCESS_PROGRAM=program,
                ),
                patch("clawmark.llm.provider.shutil.which", return_value="/fake/codex"),
            ):
                provider = CodexProvider()

                def respond(argv, prompt):
                    self.assertEqual(prompt, messages[0]["content"])
                    self.assertEqual(argv[argv.index("--model") + 1], "gpt-6-sol")
                    self.assertEqual(argv[argv.index("--sandbox") + 1], "read-only")
                    if effort:
                        self.assertEqual(
                            argv[argv.index("--config") + 1],
                            f'model_reasoning_effort="{effort}"',
                        )
                    else:
                        self.assertNotIn("--config", argv)
                    if program:
                        self.assertEqual(
                            argv[argv.index("--cyber-access-program") + 1], program
                        )
                    else:
                        self.assertNotIn("--cyber-access-program", argv)
                    Path(argv[argv.index("--output-last-message") + 1]).write_text(
                        '{"functions": []}', encoding="utf-8"
                    )
                    return SimpleNamespace(stdout="")

                try:
                    with patch.object(provider, "_run", side_effect=respond) as run:
                        self.assertEqual(
                            provider.chat(messages, "gpt-6-sol"), '{"functions": []}'
                        )
                        run.assert_called_once()
                finally:
                    provider._workspace.cleanup()

    def test_invalid_access_program_fails_before_launching_codex(self):
        with (
            patch.dict(os.environ, CODEX_CYBER_ACCESS_PROGRAM="blue"),
            patch("clawmark.llm.provider.shutil.which", return_value="/fake/codex"),
        ):
            provider = CodexProvider()
            try:
                with patch.object(provider, "_run") as run:
                    with self.assertRaisesRegex(
                        ValueError, "CODEX_CYBER_ACCESS_PROGRAM"
                    ):
                        provider.chat([], "gpt-6-sol")
                    run.assert_not_called()
            finally:
                provider._workspace.cleanup()


class CliAuthenticationTests(unittest.TestCase):
    def test_codex_api_key_cyber_failure_stops_once_with_a_safe_recovery_hint(self):
        message = (
            "Cyber access programs are disabled for this API-key session. "
            "private-payload-token"
        )
        response = SimpleNamespace(
            returncode=1,
            stdout="\n".join(
                json.dumps(event)
                for event in (
                    {"type": "thread.started", "thread_id": "fixture"},
                    {"type": "turn.started"},
                    {"type": "error", "message": message},
                    {"type": "turn.failed", "error": {"message": message}},
                )
            ),
            stderr="An unrelated startup warning",
        )
        with (
            patch("clawmark.llm.provider.shutil.which", return_value="/fake/codex"),
            patch("clawmark.llm.provider.subprocess.run", return_value=response) as run,
            patch("clawmark.llm.analyzer.time.sleep") as sleep,
        ):
            provider = CodexProvider()
            try:
                ai = AIAnalyzer(model_name="gpt-6-sol", provider=provider)
                with self.assertRaises(ProviderRequestFailed) as caught:
                    ai._call_api(messages=[], model=ai.model_name)
                self.assertIsInstance(
                    caught.exception.__cause__, ProviderConfigurationError
                )
                metrics = ai.ledger.snapshot()
                self.assertEqual(metrics["attempts"], 1)
                self.assertFalse(ai.ledger.can_schedule)
                self.assertIn(
                    "Unset CODEX_CYBER_ACCESS_PROGRAM",
                    metrics["requests"][0]["error_hint"],
                )
                self.assertIn("server defaults", metrics["requests"][0]["error_hint"])
                self.assertNotIn("private-payload-token", json.dumps(metrics))
                run.assert_called_once()
                sleep.assert_not_called()
            finally:
                provider._workspace.cleanup()

    def test_inaccessible_model_stops_once_and_explains_configuration(self):
        message = (
            "There's an issue with the selected model (claude-fable-5.1). "
            "It may not exist or you may not have access to it. "
            "Run --model to pick a different model. private-payload-token"
        )
        for exit_code in (0, 1):
            with (
                self.subTest(exit_code=exit_code),
                patch(
                    "clawmark.llm.provider.shutil.which", return_value="/fake/claude"
                ),
                patch(
                    "clawmark.llm.provider.subprocess.run",
                    return_value=SimpleNamespace(
                        returncode=exit_code,
                        stdout=json.dumps({"is_error": True, "result": message}),
                        stderr="",
                    ),
                ) as run,
                patch("clawmark.llm.analyzer.time.sleep") as sleep,
            ):
                provider = ClaudeCodeProvider()
                try:
                    ai = AIAnalyzer(model_name="configured-model", provider=provider)
                    with self.assertRaises(ProviderRequestFailed) as caught:
                        ai._call_api(messages=[], model=ai.model_name)
                    self.assertIsInstance(
                        caught.exception.__cause__, ProviderModelError
                    )
                    self.assertEqual(run.call_count, 1)
                    self.assertFalse(ai.ledger.can_schedule)
                    metrics = ai.ledger.snapshot()
                    self.assertIn("AI_MODEL", metrics["requests"][0]["error_hint"])
                    self.assertNotIn("private-payload-token", json.dumps(metrics))
                    sleep.assert_not_called()
                finally:
                    provider._workspace.cleanup()

    def test_claude_expired_oauth_stops_once_and_exposes_only_safe_hint(self):
        message = (
            "Failed to authenticate: OAuth session expired and could not be refreshed; "
            "private-payload-token"
        )
        for exit_code in (0, 1):
            for fields in (
                {"result": message},
                {"errors": [message]},
                {"error": {"message": message}},
            ):
                with self.subTest(exit_code=exit_code, field=next(iter(fields))):
                    response = SimpleNamespace(
                        returncode=exit_code,
                        stdout=json.dumps(
                            {
                                "usage": {"padding": "x" * 1000},
                                "is_error": True,
                                "subtype": "success",
                                **fields,
                            }
                        ),
                        stderr="An unrelated startup warning",
                    )
                    with (
                        patch(
                            "clawmark.llm.provider.shutil.which",
                            return_value="/fake/claude",
                        ),
                        patch(
                            "clawmark.llm.provider.subprocess.run",
                            return_value=response,
                        ) as run,
                        patch("clawmark.llm.analyzer.time.sleep") as sleep,
                    ):
                        provider = ClaudeCodeProvider()
                        try:
                            ai = AIAnalyzer(
                                model_name="configured-model",
                                provider=provider,
                                ledger=RequestLedger(100),
                            )
                            with self.assertRaises(ProviderRequestFailed) as caught:
                                ai._call_api(messages=[], model=ai.model_name)
                            self.assertIsInstance(
                                caught.exception.__cause__, ProviderAuthenticationError
                            )
                            metrics = ai.ledger.snapshot()
                            self.assertEqual(metrics["attempts"], 1)
                            self.assertEqual(
                                metrics["stop_reason"], "Permanent provider failure"
                            )
                            self.assertIn(
                                "claude auth login",
                                metrics["requests"][0]["error_hint"],
                            )
                            self.assertNotIn(
                                "private-payload-token", json.dumps(metrics)
                            )
                            self.assertEqual(run.call_count, 1)
                            sleep.assert_not_called()
                        finally:
                            provider._workspace.cleanup()

    def test_codex_expired_credentials_use_codex_login_hint(self):
        response = SimpleNamespace(
            returncode=1, stdout="", stderr="OAuth refresh token expired"
        )
        with (
            patch("clawmark.llm.provider.shutil.which", return_value="/fake/codex"),
            patch("clawmark.llm.provider.subprocess.run", return_value=response) as run,
        ):
            provider = CodexProvider()
            try:
                ai = AIAnalyzer(model_name="configured-model", provider=provider)
                with self.assertRaises(ProviderRequestFailed):
                    ai._call_api(messages=[], model=ai.model_name)
                self.assertEqual(run.call_count, 1)
                self.assertIn(
                    "codex login", ai.ledger.snapshot()["requests"][0]["error_hint"]
                )
                self.assertFalse(ai.ledger.can_schedule)
            finally:
                provider._workspace.cleanup()

    def test_transient_cli_error_can_retry_and_recover(self):
        failure = SimpleNamespace(
            returncode=1,
            stdout=json.dumps(
                {"is_error": True, "subtype": "rate_limit", "result": "Try later"}
            ),
            stderr="",
        )
        success = SimpleNamespace(
            returncode=0,
            stdout=json.dumps({"result": '{"functions": []}'}),
            stderr="",
        )
        with (
            patch("clawmark.llm.provider.shutil.which", return_value="/fake/claude"),
            patch(
                "clawmark.llm.provider.subprocess.run", side_effect=[failure, success]
            ) as run,
            patch("clawmark.llm.analyzer.time.sleep"),
        ):
            provider = ClaudeCodeProvider()
            try:
                ai = AIAnalyzer(model_name="configured-model", provider=provider)
                result = ai._call_api(messages=[], model=ai.model_name)
                self.assertEqual(json.loads(result), {"functions": []})
                self.assertEqual(run.call_count, 2)
                self.assertTrue(ai.ledger.can_schedule)
                self.assertIsNone(ai.ledger.snapshot()["requests"][0]["error_hint"])
            finally:
                provider._workspace.cleanup()

    def test_structured_refusal_is_not_lost_when_extracting_error_detail(self):
        response = SimpleNamespace(
            returncode=1,
            stdout=json.dumps({"stop_reason": "refusal", "result": "Declined"}),
            stderr="",
        )
        with (
            patch("clawmark.llm.provider.shutil.which", return_value="/fake/claude"),
            patch("clawmark.llm.provider.subprocess.run", return_value=response) as run,
        ):
            provider = ClaudeCodeProvider()
            try:
                ai = AIAnalyzer(model_name="configured-model", provider=provider)
                with self.assertRaises(ProviderRefusal):
                    ai._call_api(messages=[], model=ai.model_name)
                self.assertEqual(run.call_count, 1)
            finally:
                provider._workspace.cleanup()


if __name__ == "__main__":
    unittest.main()
