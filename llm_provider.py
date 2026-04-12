"""LLM provider abstraction layer.

Supports multiple backends behind a unified chat() interface:
  - huggingface  (HuggingFace Inference API via fireworks-ai)
  - openai       (OpenAI GPT models)
  - anthropic    (Anthropic Claude models)
  - ollama       (Local Ollama instance)
  - openai-compatible  (Any OpenAI-compatible endpoint)
"""

import logging
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)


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
        return response.choices[0].message["content"].strip()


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
        kwargs = dict(api_key=api_key, timeout=timeout)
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
        return response.choices[0].message.content.strip()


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
        self.client = Anthropic(api_key=api_key, timeout=timeout)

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
        text = response.content[0].text.strip()

        # Claude sometimes wraps JSON in ```json ... ``` blocks despite instructions.
        # Strip that if present.
        if text.startswith("```"):
            lines = text.split("\n")
            # Remove first and last lines (``` markers)
            if lines[-1].strip() == "```":
                lines = lines[1:-1]
            elif lines[0].startswith("```"):
                lines = lines[1:]
            text = "\n".join(lines).strip()

        return text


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
        for chunk in stream:
            delta = chunk.choices[0].delta
            if delta.content:
                chunks.append(delta.content)
        return "".join(chunks).strip()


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
        self.client = OpenAI(api_key=api_key, base_url=base_url, timeout=timeout)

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
        for chunk in stream:
            delta = chunk.choices[0].delta
            if delta.content:
                chunks.append(delta.content)
        return "".join(chunks).strip()


def create_provider(
    provider_name: str,
    api_key: Optional[str] = None,
    base_url: Optional[str] = None,
    timeout: int = 30,
) -> LLMProvider:
    """Factory function to create an LLM provider by name.

    Args:
        provider_name: One of 'huggingface', 'openai', 'anthropic', 'ollama',
                        'openai-compatible'.
        api_key: API key/token for the provider.
        base_url: Base URL override (required for openai-compatible, optional
                  for ollama).
        timeout: Request timeout in seconds.

    Returns:
        An LLMProvider instance.

    Raises:
        ValueError: If provider_name is not recognized.
        ImportError: If the required package for the provider is not installed.
    """
    name = provider_name.lower().strip()

    if name == "huggingface":
        return HuggingFaceProvider(api_key=api_key, timeout=timeout)

    elif name == "openai":
        if not api_key:
            raise ValueError("AI_API_KEY is required for the OpenAI provider.")
        return OpenAIProvider(api_key=api_key, base_url=base_url, timeout=timeout)

    elif name == "anthropic":
        if not api_key:
            raise ValueError("AI_API_KEY is required for the Anthropic provider.")
        return AnthropicProvider(api_key=api_key, timeout=timeout)

    elif name == "ollama":
        url = base_url or "http://localhost:11434/v1"
        return OllamaProvider(base_url=url, timeout=timeout)

    elif name == "openai-compatible":
        if not base_url:
            raise ValueError(
                "AI_BASE_URL is required for the openai-compatible provider."
            )
        return OpenAICompatibleProvider(
            api_key=api_key or "no-key", base_url=base_url, timeout=timeout
        )

    else:
        raise ValueError(
            f"Unknown AI provider: '{provider_name}'. "
            f"Supported: huggingface, openai, anthropic, ollama, openai-compatible"
        )
