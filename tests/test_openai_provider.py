"""OpenAI transport contracts using recorded responses, without network calls."""

import copy
import json
import os
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import httpx
import openai

from clawmark.llm.analyzer import AIAnalyzer
from clawmark.llm.provider import OpenAIProvider, ProviderRefusal
from clawmark.llm.runtime import ProviderConfigurationError, ProviderRequestFailed


FUNCTION = {
    "id": "fixture",
    "name": "fcn_1000",
    "rename_function": True,
    "code": "int fcn_1000(int param_1, int param_2) { return param_1 + param_2; }",
    "variables": ["param_1", "param_2"],
}
NAMES = {
    "functions": [
        {
            "id": "fixture",
            "function_name": "add_values",
            "variables": [{"old_name": "param_1", "new_name": "left_value"}],
        }
    ]
}


def completed_response():
    return SimpleNamespace(
        output_text=json.dumps(NAMES),
        output=[SimpleNamespace(type="message", content=[])],
        status="completed",
        incomplete_details=None,
        usage=SimpleNamespace(
            input_tokens=40,
            output_tokens=25,
            input_tokens_details=SimpleNamespace(cached_tokens=12),
            output_tokens_details=SimpleNamespace(reasoning_tokens=10),
        ),
    )


class OpenAIProviderTests(unittest.TestCase):
    def test_reasoning_and_daybreak_use_responses_with_validated_names_and_usage(self):
        schema_before = copy.deepcopy(AIAnalyzer.RENAME_SYMBOLS_SCHEMA)
        with (
            patch.dict(
                os.environ,
                AI_REASONING_EFFORT="max",
                AI_CYBER_ACCESS_PROGRAM="daybreak_blue",
            ),
            patch("openai.OpenAI") as client_class,
        ):
            client = client_class.return_value
            client.responses.create.return_value = completed_response()
            ai = AIAnalyzer(
                model_name="gpt-6-sol", provider=OpenAIProvider(api_key="fixture-key")
            )
            result = ai.rename_symbols_batch([FUNCTION], raise_errors=True)
            self.assertEqual(
                result,
                {
                    "fixture": {
                        "function_name": "add_values",
                        "variables": {"param_1": "left_value"},
                    }
                },
            )
            request = client.responses.create.call_args.kwargs
            self.assertEqual(request["model"], "gpt-6-sol")
            self.assertEqual(request["reasoning"], {"effort": "max"})
            self.assertEqual(
                request["extra_body"],
                {"access_programs": {"cyber": "daybreak_blue"}},
            )
            self.assertEqual(request["max_output_tokens"], 8000)
            self.assertFalse(request["store"])
            self.assertNotIn("temperature", request)
            self.assertIn(FUNCTION["code"], request["input"][0]["content"])
            output_format = request["text"]["format"]
            self.assertEqual(output_format["type"], "json_schema")
            self.assertTrue(output_format["strict"])
            self.assertFalse(output_format["schema"]["additionalProperties"])
            self.assertEqual(AIAnalyzer.RENAME_SYMBOLS_SCHEMA, schema_before)
            usage = ai.ledger.snapshot()["usage"]
            self.assertEqual(usage["input_tokens"], 40)
            self.assertEqual(usage["output_tokens"], 25)
            self.assertEqual(usage["cached_input_tokens"], 12)
            self.assertEqual(usage["reasoning_output_tokens"], 10)
            client.responses.create.assert_called_once()
            client.chat.completions.create.assert_not_called()

    def test_unconfigured_openai_preserves_chat_completions(self):
        with (
            patch.dict(os.environ, AI_REASONING_EFFORT="", AI_CYBER_ACCESS_PROGRAM=""),
            patch("openai.OpenAI") as client_class,
        ):
            client = client_class.return_value
            client.chat.completions.create.return_value = SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        message=SimpleNamespace(content="answer"), finish_reason="stop"
                    )
                ],
                usage=None,
            )
            provider = OpenAIProvider(api_key="fixture-key")
            self.assertEqual(provider.chat([], "gpt-4o"), "answer")
            client.chat.completions.create.assert_called_once()
            client.responses.create.assert_not_called()

    def test_reasoning_only_leaves_access_program_unspecified_and_usage_unknown(self):
        with (
            patch.dict(
                os.environ, AI_REASONING_EFFORT="high", AI_CYBER_ACCESS_PROGRAM=""
            ),
            patch("openai.OpenAI") as client_class,
        ):
            client = client_class.return_value
            response = completed_response()
            response.usage = None
            client.responses.create.return_value = response
            result = OpenAIProvider(api_key="fixture-key").chat([], "gpt-6-sol")
            self.assertNotIn("extra_body", client.responses.create.call_args.kwargs)
            self.assertIsNone(result.input_tokens)
            self.assertIsNone(result.reasoning_output_tokens)

    def test_access_program_rejection_stops_once_and_does_not_expose_payloads(self):
        response = httpx.Response(
            403, request=httpx.Request("POST", "https://api.openai.com/v1/responses")
        )
        error = openai.PermissionDeniedError(
            "private-payload-token",
            response=response,
            body={
                "code": "access_program_not_enabled",
                "message": "private-payload-token",
            },
        )
        with (
            patch.dict(
                os.environ,
                AI_REASONING_EFFORT="max",
                AI_CYBER_ACCESS_PROGRAM="daybreak_blue",
            ),
            patch("openai.OpenAI") as client_class,
            patch("clawmark.llm.analyzer.time.sleep") as sleep,
        ):
            client = client_class.return_value
            client.responses.create.side_effect = error
            ai = AIAnalyzer(
                model_name="gpt-6-sol", provider=OpenAIProvider(api_key="fixture-key")
            )
            with self.assertRaises(ProviderRequestFailed) as caught:
                ai.rename_symbols_batch([FUNCTION], raise_errors=True)
            self.assertIsInstance(
                caught.exception.__cause__, ProviderConfigurationError
            )
            metrics = ai.ledger.snapshot()
            self.assertEqual(metrics["attempts"], 1)
            self.assertFalse(ai.ledger.can_schedule)
            self.assertIn(
                "AI_CYBER_ACCESS_PROGRAM", metrics["requests"][0]["error_hint"]
            )
            self.assertNotIn("private-payload-token", json.dumps(metrics))
            client.responses.create.assert_called_once()
            sleep.assert_not_called()

    def test_incomplete_response_does_not_become_a_naming_decision(self):
        with (
            patch.dict(
                os.environ, AI_REASONING_EFFORT="max", AI_CYBER_ACCESS_PROGRAM=""
            ),
            patch("openai.OpenAI") as client_class,
        ):
            response = completed_response()
            response.status = "incomplete"
            response.incomplete_details = SimpleNamespace(reason="max_output_tokens")
            client = client_class.return_value
            client.responses.create.return_value = response
            ai = AIAnalyzer(
                model_name="gpt-6-sol", provider=OpenAIProvider(api_key="fixture-key")
            )
            with self.assertRaisesRegex(ValueError, "incomplete output"):
                ai.rename_symbols_batch([FUNCTION], raise_errors=True)
            client.responses.create.assert_called_once()

    def test_refusal_stops_without_retrying(self):
        with (
            patch.dict(
                os.environ, AI_REASONING_EFFORT="max", AI_CYBER_ACCESS_PROGRAM=""
            ),
            patch("openai.OpenAI") as client_class,
            patch("clawmark.llm.analyzer.time.sleep") as sleep,
        ):
            response = completed_response()
            response.output = [
                SimpleNamespace(
                    type="message",
                    content=[
                        SimpleNamespace(type="refusal", refusal="private-payload")
                    ],
                )
            ]
            client = client_class.return_value
            client.responses.create.return_value = response
            ai = AIAnalyzer(
                model_name="gpt-6-sol", provider=OpenAIProvider(api_key="fixture-key")
            )
            with self.assertRaises(ProviderRefusal):
                ai.rename_symbols_batch([FUNCTION], raise_errors=True)
            client.responses.create.assert_called_once()
            sleep.assert_not_called()


if __name__ == "__main__":
    unittest.main()
