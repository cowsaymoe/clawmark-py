"""Validate local provider configuration without creating clients or logging secrets."""

import shutil
from typing import Optional
from urllib.parse import urlsplit

from clawmark.backends.errors import InvalidSettings, MissingTool


CLI_PROVIDERS = ("claude-code", "codex")
SUPPORTED_PROVIDERS = (
    "huggingface",
    "openai",
    "anthropic",
    "ollama",
    "openai-compatible",
) + CLI_PROVIDERS


def validate_provider_settings(
    provider_name: str,
    api_key: Optional[str] = None,
    base_url: Optional[str] = None,
    timeout: Optional[int] = None,
    cli_path: Optional[str] = None,
    *,
    require_huggingface_key: bool = False,
) -> str:
    name = provider_name.lower().strip()
    if name not in SUPPORTED_PROVIDERS:
        raise InvalidSettings(
            "AI_PROVIDER must be one of: " + ", ".join(SUPPORTED_PROVIDERS)
        )
    if (
        name in ("openai", "anthropic")
        or (name == "huggingface" and require_huggingface_key)
    ) and not api_key:
        raise InvalidSettings("AI_API_KEY is required for the selected provider")
    if timeout is not None and (type(timeout) is not int or timeout < 1):
        raise InvalidSettings("API_TIMEOUT must be a positive integer")
    if name == "openai-compatible" and not base_url:
        raise InvalidSettings(
            "AI_BASE_URL is required for the openai-compatible provider"
        )
    if base_url and name in ("openai", "openai-compatible", "ollama"):
        try:
            url = urlsplit(base_url)
            valid = url.scheme in ("http", "https") and bool(url.hostname)
            _ = url.port
        except ValueError:
            valid = False
        if not valid:
            raise InvalidSettings(
                "AI_BASE_URL must be an HTTP(S) URL with a valid host and port"
            )
    if name in CLI_PROVIDERS and not shutil.which(
        cli_path or ("claude" if name == "claude-code" else "codex")
    ):
        raise MissingTool("Provider CLI was not found; install it or set AI_CLI_PATH")
    return name
