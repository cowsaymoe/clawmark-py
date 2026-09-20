"""LLM provider abstraction layer.

Supports multiple backends behind a unified chat() interface.

Network API backends (require an API key):
  - huggingface  (HuggingFace Inference API via fireworks-ai)
  - openai       (OpenAI GPT models)
  - anthropic    (Anthropic Claude models)
  - ollama       (Local Ollama instance over HTTP)
  - openai-compatible  (Any OpenAI-compatible endpoint)

Local CLI backends (reuse the CLI's own logged-in session, no API key):
  - claude-code  (drives the `claude` CLI as a subprocess)
  - codex        (drives the `codex` CLI as a subprocess)

The CLI backends exist so ClawMark can run against an existing Claude or
ChatGPT subscription instead of separately-billed API credits.  They are
markedly slower than the API backends -- each call pays process startup on top
of inference. Reconstruction batches naming after native extraction and limits
repairs to diagnostics from emitted code.
"""

import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
from typing import Dict, List, Optional

from clawmark.llm.runtime import (
    Completion,
    ProviderAuthenticationError,
    ProviderModelError,
)

logger = logging.getLogger(__name__)


class ProviderRefusal(RuntimeError):
    """The model declined to answer, so retrying the same prompt is pointless.

    Worth distinguishing from a transient failure: refusals are deterministic,
    and in binary reconstruction they cluster on exactly the functions that
    matter most -- the ones containing the vulnerabilities.
    """


def strip_json_fences(text: str) -> str:
    """Remove a markdown code fence wrapping a JSON response.

    Models asked for raw JSON routinely wrap it in ```json ... ``` anyway.
    Every provider that cannot enforce a schema natively has to undo that, so
    it lives here rather than being reimplemented per provider.
    """
    text = text.strip()
    if not text.startswith("```"):
        return text

    lines = text.split("\n")
    if lines[-1].strip() == "```":
        lines = lines[1:-1]
    else:
        lines = lines[1:]
    return "\n".join(lines).strip()


class LLMProvider:
    """Base class for LLM providers.

    Subclasses must implement chat() which returns the model's text response.
    """

    def chat(
        self,
        messages: List[Dict[str, str]],
        model: str,
        max_tokens: int = 3000,
        temperature: float = 0.3,
        response_format: Optional[Dict] = None,
    ) -> str:
        """Send a chat completion request and return the response text.

        Args:
            messages: List of {"role": "...", "content": "..."} dicts.
            model: Model identifier.
            max_tokens: Maximum tokens in the response.
            temperature: Sampling temperature.
            response_format: Optional JSON schema/format hint. Providers that
                don't support it natively will inject a JSON instruction into
                the prompt instead.

        Returns:
            The model's text response.

        Raises:
            Exception on API errors (caller handles retries).
        """
        raise NotImplementedError


class HuggingFaceProvider(LLMProvider):
    """HuggingFace Inference API (via fireworks-ai or other providers)."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        provider: str = "fireworks-ai",
        timeout: int = 30,
    ):
        from huggingface_hub import InferenceClient

        self.client = (
            InferenceClient(token=api_key, provider=provider, timeout=timeout)
            if api_key
            else InferenceClient(timeout=timeout)
        )

    def chat(
        self, messages, model, max_tokens=3000, temperature=0.3, response_format=None
    ):
        kwargs = dict(
            messages=messages,
            model=model,
            max_tokens=max_tokens,
            temperature=temperature,
            stream=False,
        )
        if response_format:
            kwargs["response_format"] = response_format

        response = self.client.chat.completions.create(**kwargs)
        usage = response.usage
        return Completion(
            response.choices[0].message["content"].strip(),
            input_tokens=usage.prompt_tokens if usage else None,
            output_tokens=usage.completion_tokens if usage else None,
            finish_reason=response.choices[0].finish_reason,
        )


class OpenAIProvider(LLMProvider):
    """OpenAI API (GPT-4o, GPT-4, etc.)."""

    def __init__(self, api_key: str, base_url: Optional[str] = None, timeout: int = 30):
        try:
            from openai import OpenAI
        except ImportError:
            raise ImportError(
                "The 'openai' package is required for the OpenAI provider. "
                "Install it with: pip install openai"
            )
        kwargs = dict(api_key=api_key, timeout=timeout, max_retries=0)
        if base_url:
            kwargs["base_url"] = base_url
        self.client = OpenAI(**kwargs)

    def chat(
        self, messages, model, max_tokens=3000, temperature=0.3, response_format=None
    ):
        kwargs = dict(
            messages=messages,
            model=model,
            max_tokens=max_tokens,
            temperature=temperature,
        )
        if response_format:
            # OpenAI supports json_object and json_schema (structured outputs).
            # Convert HuggingFace-style json_schema to OpenAI format if needed.
            rf = response_format
            if rf.get("type") == "json_schema" and "json_schema" in rf:
                # OpenAI structured outputs expect: {"type": "json_schema",
                #   "json_schema": {"name": "...", "schema": {...}}}
                schema = rf["json_schema"]
                if "name" not in schema:
                    kwargs["response_format"] = {
                        "type": "json_schema",
                        "json_schema": {
                            "name": "response",
                            "schema": schema,
                        },
                    }
                else:
                    kwargs["response_format"] = rf
            else:
                kwargs["response_format"] = rf

        response = self.client.chat.completions.create(**kwargs)
        usage = response.usage
        return Completion(
            response.choices[0].message.content.strip(),
            input_tokens=usage.prompt_tokens if usage else None,
            output_tokens=usage.completion_tokens if usage else None,
            finish_reason=response.choices[0].finish_reason,
        )


class AnthropicProvider(LLMProvider):
    """Anthropic Claude API."""

    def __init__(self, api_key: str, timeout: int = 30):
        try:
            from anthropic import Anthropic
        except ImportError:
            raise ImportError(
                "The 'anthropic' package is required for the Anthropic provider. "
                "Install it with: pip install anthropic"
            )
        self.client = Anthropic(api_key=api_key, timeout=timeout, max_retries=0)

    def chat(
        self, messages, model, max_tokens=3000, temperature=0.3, response_format=None
    ):
        # Anthropic uses a different message format: system is a top-level param,
        # not a message role. Extract system messages if present.
        system_parts = []
        user_messages = []
        for msg in messages:
            if msg["role"] == "system":
                system_parts.append(msg["content"])
            else:
                user_messages.append(msg)

        # If no user messages were provided (all system), convert the last
        # system message to a user message so the API call is valid.
        if not user_messages and system_parts:
            last = system_parts.pop()
            user_messages.append({"role": "user", "content": last})

        # Anthropic doesn't support response_format natively.
        # Inject JSON instruction into the last user message if needed.
        if response_format and user_messages:
            json_instruction = (
                "\n\nIMPORTANT: You MUST respond with valid JSON only. "
                "No markdown, no code fences, no extra text."
            )
            last_msg = user_messages[-1].copy()
            last_msg["content"] = last_msg["content"] + json_instruction
            user_messages[-1] = last_msg

        kwargs = dict(
            messages=user_messages,
            model=model,
            max_tokens=max_tokens,
            temperature=temperature,
        )
        if system_parts:
            kwargs["system"] = "\n\n".join(system_parts)

        response = self.client.messages.create(**kwargs)
        return Completion(
            strip_json_fences(response.content[0].text),
            input_tokens=response.usage.input_tokens,
            output_tokens=response.usage.output_tokens,
            finish_reason=response.stop_reason,
        )


class OllamaProvider(LLMProvider):
    """Local Ollama instance (OpenAI-compatible API).

    Uses streaming by default so that slow local models don't hit the
    read-timeout while generating long responses.
    """

    def __init__(self, base_url: str = "http://localhost:11434/v1", timeout: int = 120):
        try:
            from openai import OpenAI
        except ImportError:
            raise ImportError(
                "The 'openai' package is required for the Ollama provider. "
                "Install it with: pip install openai"
            )
        self.client = OpenAI(
            api_key="ollama",  # Ollama doesn't need a real key
            base_url=base_url,
            timeout=timeout,
            max_retries=0,
        )

    def chat(
        self, messages, model, max_tokens=3000, temperature=0.3, response_format=None
    ):
        kwargs = dict(
            messages=messages,
            model=model,
            max_tokens=max_tokens,
            temperature=temperature,
            stream=True,
        )
        # Ollama supports {"type": "json_object"} for JSON mode
        if response_format:
            kwargs["response_format"] = {"type": "json_object"}

        # Stream the response so the timeout applies per-chunk, not to the
        # entire generation.  This prevents read-timeouts on slow local models.
        stream = self.client.chat.completions.create(**kwargs)
        chunks = []
        usage = None
        finish_reason = None
        for chunk in stream:
            if chunk.usage:
                usage = chunk.usage
            if chunk.choices:
                choice = chunk.choices[0]
                finish_reason = choice.finish_reason or finish_reason
                if choice.delta.content:
                    chunks.append(choice.delta.content)
        return Completion(
            "".join(chunks).strip(),
            input_tokens=usage.prompt_tokens if usage else None,
            output_tokens=usage.completion_tokens if usage else None,
            finish_reason=finish_reason,
        )


class OpenAICompatibleProvider(LLMProvider):
    """Any OpenAI-compatible endpoint (vLLM, LM Studio, Together AI, etc.).

    Uses streaming by default (same rationale as OllamaProvider).
    """

    def __init__(self, api_key: str, base_url: str, timeout: int = 30):
        try:
            from openai import OpenAI
        except ImportError:
            raise ImportError(
                "The 'openai' package is required for OpenAI-compatible providers. "
                "Install it with: pip install openai"
            )
        self.client = OpenAI(
            api_key=api_key, base_url=base_url, timeout=timeout, max_retries=0
        )

    def chat(
        self, messages, model, max_tokens=3000, temperature=0.3, response_format=None
    ):
        kwargs = dict(
            messages=messages,
            model=model,
            max_tokens=max_tokens,
            temperature=temperature,
            stream=True,
        )
        # Try json_object mode -- most compatible option
        if response_format:
            kwargs["response_format"] = {"type": "json_object"}

        stream = self.client.chat.completions.create(**kwargs)
        chunks = []
        usage = None
        finish_reason = None
        for chunk in stream:
            if chunk.usage:
                usage = chunk.usage
            if chunk.choices:
                choice = chunk.choices[0]
                finish_reason = choice.finish_reason or finish_reason
                if choice.delta.content:
                    chunks.append(choice.delta.content)
        return Completion(
            "".join(chunks).strip(),
            input_tokens=usage.prompt_tokens if usage else None,
            output_tokens=usage.completion_tokens if usage else None,
            finish_reason=finish_reason,
        )


class LocalCliProvider(LLMProvider):
    """Base class for backends that drive a locally installed CLI.

    Both supported CLIs are agentic coding tools: left to their defaults they
    read and edit the working directory.  Used here purely as text generators,
    so every subclass MUST pass flags that disable tool use -- otherwise
    analyzing a binary could rewrite the ClawMark checkout it is run from.

    ``max_tokens`` and ``temperature`` are accepted for interface compatibility
    and **ignored**: neither CLI exposes them.  Callers should not assume a
    requested temperature took effect.
    """

    # Subclasses define these.
    EXECUTABLE: str = ""
    LOGIN_HINT: str = ""
    # Generous: a CLI call pays process startup plus full inference, and the
    # 30s that suits a hosted API guarantees a timeout here.
    DEFAULT_TIMEOUT: int = 300

    def __init__(self, executable: Optional[str] = None, timeout: Optional[int] = None):
        self.timeout = timeout or self.DEFAULT_TIMEOUT
        requested = executable or self.EXECUTABLE
        resolved = shutil.which(requested)
        if resolved is None:
            raise ValueError(
                f"The '{requested}' CLI was not found on PATH. Install it and sign "
                f"in ({self.LOGIN_HINT}), or set AI_CLI_PATH to its full path."
            )
        self.executable = resolved
        # Exposed so callers can report spend; these CLIs are not free even
        # when billed against a subscription.
        self.total_cost_usd = 0.0

        # Run from an empty directory rather than the caller's.  Both CLIs load
        # project context from their working directory -- CLAUDE.md/AGENT.md,
        # git state, and whatever files they can read.  Left in ClawMark's own
        # checkout, every single call would carry ClawMark's instructions as
        # context: wasted tokens on hundreds of calls, and a real chance the
        # model follows those instructions instead of just rewriting the
        # decompiled C it was handed.  Held on the instance so it survives for
        # the provider's lifetime and is removed with it.
        self._workspace = tempfile.TemporaryDirectory(prefix="clawmark-cli-")

    @staticmethod
    def flatten_messages(messages: List[Dict[str, str]]) -> str:
        """Collapse a role-tagged message list into one prompt.

        Neither CLI takes a structured conversation for a one-shot run, so
        system context is folded in ahead of the user turn.
        """
        system_parts = [m["content"] for m in messages if m["role"] == "system"]
        other_parts = [m["content"] for m in messages if m["role"] != "system"]
        return "\n\n".join(system_parts + other_parts).strip()

    @staticmethod
    def extract_schema(response_format: Optional[Dict]) -> Optional[Dict]:
        """Pull the bare JSON Schema out of a response_format hint.

        Handles both shapes in use: this codebase's
        ``{"type": "json_schema", "json_schema": <schema>}`` and OpenAI's
        nested ``{"json_schema": {"name": ..., "schema": <schema>}}``.
        Returns None when the caller did not ask for structured output.
        """
        if not response_format:
            return None
        schema = response_format.get("json_schema")
        if not isinstance(schema, dict):
            return None
        if "schema" in schema and isinstance(schema["schema"], dict):
            return schema["schema"]
        return schema

    def _run(self, argv: List[str], prompt: str) -> subprocess.CompletedProcess:
        """Invoke the CLI with the prompt on stdin.

        stdin rather than argv because prompts carry multi-KB of decompiled C
        and would otherwise risk the ~32 KB Windows command-line limit.

        Raises on non-zero exit with stderr attached, so the retry/backoff in
        AIAnalyzer._call_api can act on it.
        """
        try:
            result = subprocess.run(
                argv,
                input=prompt,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                encoding="utf-8",
                errors="replace",
                cwd=self._workspace.name,
            )
        except subprocess.TimeoutExpired as e:
            raise TimeoutError(
                f"{os.path.basename(self.executable)} did not respond within "
                f"{self.timeout}s. Raise API_TIMEOUT, or check that the CLI is "
                f"signed in ({self.LOGIN_HINT}) -- an expired session can hang "
                f"instead of failing."
            ) from e

        if result.returncode != 0:
            # Claude can put its actual error after a large usage object on
            # stdout while stderr contains an unrelated startup warning.
            detail = self._failure_detail(result.stdout, result.stderr)
            if re.search(
                r'"stop_reason"\s*:\s*"refusal"',
                "\n".join([result.stdout or "", result.stderr or ""]),
            ):
                raise ProviderRefusal(
                    f"{os.path.basename(self.executable)} declined to answer. "
                    f"Reconstructing deliberately vulnerable code can trigger "
                    f"this; the function is left as raw decompiler output."
                )
            self._raise_configuration_error(detail)
            raise RuntimeError(
                f"{os.path.basename(self.executable)} exited "
                f"{result.returncode}: {detail[:500]}"
            )
        return result

    @staticmethod
    def _failure_detail(stdout: str, stderr: str = "") -> str:
        """Extract structured error fields before truncating diagnostic text."""
        try:
            payload = json.loads(stdout)
        except (TypeError, ValueError):
            payload = None
        if isinstance(payload, dict):
            details = []
            for key in ("result", "errors", "error"):
                value = payload.get(key)
                if isinstance(value, str):
                    details.append(value)
                elif isinstance(value, list):
                    details.extend(item for item in value if isinstance(item, str))
                elif isinstance(value, dict) and isinstance(value.get("message"), str):
                    details.append(value["message"])
            if details:
                return "\n".join([*details, stderr or ""]).strip()
        return "\n".join([stderr or "", stdout or ""]).strip()

    def _raise_configuration_error(self, detail: str) -> None:
        if re.search(
            r"not (?:logged|signed) in|failed to authenticate"
            r"|authentication (?:failed|required)|invalid[ _-]api[ _-]key"
            r"|unauthorized|session (?:has )?expired"
            r"|(?:oauth|refresh[ _-]token)[^\r\n]{0,100}(?:expired|refresh|invalid)",
            detail,
            re.IGNORECASE,
        ):
            raise ProviderAuthenticationError(self.LOGIN_HINT)
        if self._configuration_failure(detail):
            raise ProviderModelError()

    @staticmethod
    def _configuration_failure(detail: str) -> bool:
        return bool(
            re.search(
                r"unknown model|invalid model|issue with the selected model"
                r"|model[^\r\n]{0,150}(?:not found|does not exist|not available"
                r"|may not exist|not supported|not a recognized model"
                r"|(?:do not|don't|may not) have access)",
                detail,
                re.IGNORECASE,
            )
        )


class ClaudeCodeProvider(LocalCliProvider):
    """Drives the local Claude Code CLI (`claude -p`).

    Uses whatever session the CLI is already signed in with, so no API key is
    involved.  Set AI_MODEL to an alias (`fable`, `sonnet`, `opus`, `haiku`) or
    a full model ID.
    """

    EXECUTABLE = "claude"
    LOGIN_HINT = "run `claude auth login`"

    # The CLI needs *something* on argv, and content piped to stdin is treated
    # as additional context -- so the real prompt goes on stdin and argv only
    # points at it.  Keeps argv a fixed handful of bytes regardless of prompt size.
    STDIN_DIRECTIVE = "Follow the instructions provided on standard input."

    def __init__(self, executable: Optional[str] = None, timeout: Optional[int] = None):
        super().__init__(executable=executable, timeout=timeout)
        if os.getenv("ANTHROPIC_API_KEY"):
            logger.warning(
                "ANTHROPIC_API_KEY is set, so the Claude Code CLI will bill the "
                "Anthropic API rather than your subscription. Unset it to use the "
                "subscription this provider exists for."
            )

    def chat(
        self, messages, model, max_tokens=3000, temperature=0.3, response_format=None
    ):
        argv = [
            self.executable,
            "-p",
            self.STDIN_DIRECTIVE,
            "--output-format",
            "json",
            # --allowedTools controls permission prompts, not tool availability.
            # Remove built-in and MCP tools from this structured text request.
            "--tools",
            "",
            "--disallowedTools",
            "mcp__*",
        ]
        if model:
            argv += ["--model", model]

        schema = self.extract_schema(response_format)
        if schema:
            # Native structured-output validation, so no need to beg for JSON
            # in the prompt and unwrap fences afterwards.
            argv += ["--json-schema", json.dumps(schema)]

        result = self._run(argv, self.flatten_messages(messages))

        try:
            payload = json.loads(result.stdout)
        except json.JSONDecodeError as e:
            raise RuntimeError(
                f"Claude Code returned output that is not JSON: {result.stdout[:300]!r}"
            ) from e

        if payload.get("is_error"):
            message = (
                f"Claude Code reported an error "
                f"({payload.get('subtype', 'unknown')}): "
                f"{self._failure_detail(result.stdout)}"
            )
            self._raise_configuration_error(message)
            raise RuntimeError(message[:500])

        self.total_cost_usd += payload.get("total_cost_usd") or 0.0

        # With a schema, structured_output is the already-validated object --
        # more trustworthy than re-parsing the text form.
        if schema and isinstance(payload.get("structured_output"), dict):
            text = json.dumps(payload["structured_output"])
        else:
            text = strip_json_fences(str(payload.get("result", "")))
        usage = payload.get("usage") or {}
        return Completion(
            text,
            input_tokens=usage.get("input_tokens"),
            output_tokens=usage.get("output_tokens"),
            cost_usd=payload.get("total_cost_usd"),
            finish_reason=payload.get("stop_reason"),
        )


class CodexProvider(LocalCliProvider):
    """Drives the local Codex CLI (`codex exec`).

    Uses the session established by `codex login`.  Set AI_MODEL to a model the
    account can access (e.g. `gpt-5.1`); the CLI's configured default may be
    stale and will fail with "Model not found".
    """

    EXECUTABLE = "codex"
    LOGIN_HINT = "run `codex login`"

    @classmethod
    def to_strict_schema(cls, schema: Dict) -> Dict:
        """Rewrite a JSON Schema to satisfy OpenAI strict structured outputs.

        Codex rejects a schema outright ("'additionalProperties' is required to
        be supplied and to be false") unless every object closes itself off and
        lists all of its properties as required. ClawMark's schemas are written
        for the laxer HuggingFace/Anthropic style, so they are tightened here
        rather than duplicated per provider.
        """
        if not isinstance(schema, dict):
            return schema

        strict = dict(schema)
        if isinstance(strict.get("properties"), dict):
            strict["properties"] = {
                key: cls.to_strict_schema(value)
                for key, value in strict["properties"].items()
            }
            strict["additionalProperties"] = False
            # Strict mode requires every property be listed as required;
            # optionality is expressed by allowing null, not by omission.
            strict["required"] = list(strict["properties"].keys())
        if isinstance(strict.get("items"), dict):
            strict["items"] = cls.to_strict_schema(strict["items"])
        return strict

    def chat(
        self, messages, model, max_tokens=3000, temperature=0.3, response_format=None
    ):
        prompt = self.flatten_messages(messages)
        schema = self.extract_schema(response_format)

        # The final message is written to a file rather than scraped from the
        # JSONL event stream -- fewer moving parts, and no risk of mistaking a
        # progress event for the answer.
        with tempfile.TemporaryDirectory(prefix="clawmark-codex-") as workdir:
            answer_path = os.path.join(workdir, "answer.txt")
            argv = [
                self.executable,
                "exec",
                "-",  # read the prompt from stdin
                "--json",  # retain the CLI's structured turn usage
                "--sandbox",
                "read-only",  # never let it modify the working tree
                "--skip-git-repo-check",
                "--output-last-message",
                answer_path,
            ]
            if model:
                argv += ["--model", model]

            if schema:
                schema_path = os.path.join(workdir, "schema.json")
                with open(schema_path, "w", encoding="utf-8") as f:
                    json.dump(self.to_strict_schema(schema), f)
                argv += ["--output-schema", schema_path]

            result = self._run(argv, prompt)

            if not os.path.exists(answer_path):
                raise RuntimeError(
                    "Codex exited successfully but wrote no final message."
                )
            with open(answer_path, encoding="utf-8") as f:
                return Completion(
                    strip_json_fences(f.read()), **self._reported_usage(result.stdout)
                )

    @staticmethod
    def _reported_usage(events: str) -> Dict:
        """Read turn.completed usage; unknown fields remain unknown, not zero.

        Official event contract: https://learn.chatgpt.com/docs/non-interactive-mode
        The answer still comes exclusively from --output-last-message.
        """
        turns = []
        for line in events.splitlines():
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if isinstance(event, dict) and event.get("type") == "turn.completed":
                turns.append(
                    event.get("usage") if isinstance(event.get("usage"), dict) else {}
                )
        usage = {"finish_reason": "turn.completed" if turns else None}
        for field in (
            "input_tokens",
            "output_tokens",
            "cached_input_tokens",
            "reasoning_output_tokens",
        ):
            values = [turn.get(field) for turn in turns]
            usage[field] = (
                sum(values)
                if values and all(type(value) is int and value >= 0 for value in values)
                else None
            )
        return usage


# Provider names that talk to a locally installed CLI rather than an HTTP API.
# These need no API key -- they reuse the CLI's own signed-in session.
CLI_PROVIDERS = ("claude-code", "codex")

SUPPORTED_PROVIDERS = (
    "huggingface",
    "openai",
    "anthropic",
    "ollama",
    "openai-compatible",
) + CLI_PROVIDERS

# Applied when the caller does not pin a timeout.  Hosted APIs answer quickly;
# a local model or a CLI subprocess does not.
_DEFAULT_TIMEOUTS = {
    "huggingface": 30,
    "openai": 30,
    "anthropic": 30,
    "openai-compatible": 30,
    "ollama": 120,
    "claude-code": LocalCliProvider.DEFAULT_TIMEOUT,
    "codex": LocalCliProvider.DEFAULT_TIMEOUT,
}


def create_provider(
    provider_name: str,
    api_key: Optional[str] = None,
    base_url: Optional[str] = None,
    timeout: Optional[int] = None,
    cli_path: Optional[str] = None,
) -> LLMProvider:
    """Factory function to create an LLM provider by name.

    Args:
        provider_name: One of the names in SUPPORTED_PROVIDERS.
        api_key: API key/token. Not used by the CLI providers.
        base_url: Base URL override (required for openai-compatible, optional
                  for ollama).
        timeout: Request timeout in seconds. When None, a per-provider default
                 is used -- a value that suits a hosted API is far too short
                 for a local model or a CLI subprocess.
        cli_path: Explicit path to the CLI executable, for the CLI providers
                  only. Useful when the one on PATH is not the one you want.

    Returns:
        An LLMProvider instance.

    Raises:
        ValueError: If provider_name is not recognized.
        ImportError: If the required package for the provider is not installed.
    """
    name = provider_name.lower().strip()
    effective_timeout = timeout if timeout is not None else _DEFAULT_TIMEOUTS.get(name)

    if name == "huggingface":
        return HuggingFaceProvider(api_key=api_key, timeout=effective_timeout)

    elif name == "openai":
        if not api_key:
            raise ValueError("AI_API_KEY is required for the OpenAI provider.")
        return OpenAIProvider(
            api_key=api_key, base_url=base_url, timeout=effective_timeout
        )

    elif name == "anthropic":
        if not api_key:
            raise ValueError("AI_API_KEY is required for the Anthropic provider.")
        return AnthropicProvider(api_key=api_key, timeout=effective_timeout)

    elif name == "ollama":
        url = base_url or "http://localhost:11434/v1"
        return OllamaProvider(base_url=url, timeout=effective_timeout)

    elif name == "openai-compatible":
        if not base_url:
            raise ValueError(
                "AI_BASE_URL is required for the openai-compatible provider."
            )
        return OpenAICompatibleProvider(
            api_key=api_key or "no-key", base_url=base_url, timeout=effective_timeout
        )

    elif name == "claude-code":
        return ClaudeCodeProvider(executable=cli_path, timeout=effective_timeout)

    elif name == "codex":
        return CodexProvider(executable=cli_path, timeout=effective_timeout)

    else:
        raise ValueError(
            f"Unknown AI provider: '{provider_name}'. "
            f"Supported: {', '.join(SUPPORTED_PROVIDERS)}"
        )
