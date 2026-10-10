"""Bounded, observable model work. Unknown usage is never counted as free."""

import json
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Dict, List, Optional


class BudgetExhausted(RuntimeError):
    """No more provider attempts may start in this invocation."""


class PromptTooLarge(ValueError):
    """The complete request does not fit; its source must not be truncated."""


class ProviderUnavailable(RuntimeError):
    """The invocation stopped scheduling provider requests."""


class PermanentProviderError(RuntimeError):
    """Authentication, model selection, or another non-retryable configuration error."""


class ProviderConfigurationError(PermanentProviderError):
    """An actionable adapter-owned hint, never a raw provider error payload."""

    def __init__(self, hint: str):
        self.hint = hint
        super().__init__(hint)


class ProviderAuthenticationError(ProviderConfigurationError):
    """Rejected credentials with a safe recovery hint, without provider payloads."""

    def __init__(self, login_hint: str):
        # login_hint comes from the adapter's constant, never CLI output.
        super().__init__(
            f"Provider authentication failed or expired; {login_hint} in the same "
            "environment as ClawMark, then retry with --resume."
        )


class ProviderModelError(ProviderConfigurationError):
    """An invalid or inaccessible model needs configuration, not retries."""

    def __init__(self):
        super().__init__(
            "The provider rejected AI_MODEL. Check the exact model ID or CLI alias "
            "and your account's model access, update AI_MODEL in .env, then retry "
            "with --resume."
        )


class ProviderRequestFailed(RuntimeError):
    """Provider attempts failed without producing a candidate; preserve the cause."""


def provider_failure_hint(error: Exception) -> Optional[str]:
    """Expose only explicitly safe diagnostics, never arbitrary exception text."""
    cause = error.__cause__ if isinstance(error, ProviderRequestFailed) else error
    if isinstance(cause, ProviderConfigurationError):
        return cause.hint
    return None


class Completion(str):
    """Text-compatible response carrying provider-reported metadata.

    Text compatibility preserves the public chat interface for integrations.
    Usage and finish status remain None when an endpoint does not supply them.
    """

    def __new__(
        cls,
        text: str,
        input_tokens: Optional[int] = None,
        output_tokens: Optional[int] = None,
        cost_usd: Optional[float] = None,
        finish_reason: Optional[str] = None,
        cached_input_tokens: Optional[int] = None,
        reasoning_output_tokens: Optional[int] = None,
    ):
        value = super().__new__(cls, text)
        value.input_tokens = input_tokens
        value.output_tokens = output_tokens
        value.cost_usd = cost_usd
        value.finish_reason = finish_reason
        value.cached_input_tokens = cached_input_tokens
        value.reasoning_output_tokens = reasoning_output_tokens
        return value


def utf8_prefix(text: str, limit: int) -> str:
    """Bound contextual prose, never source code, without splitting UTF-8."""
    return text.encode("utf-8")[:limit].decode("utf-8", errors="ignore")


@dataclass(frozen=True)
class PromptLimits:
    request_bytes: int = 48000
    context_bytes: int = 8000
    string_bytes: int = 256

    def __post_init__(self):
        if min(self.request_bytes, self.context_bytes, self.string_bytes) < 1:
            raise ValueError("Prompt byte limits must be positive")

    def check(self, kwargs: Dict):
        # Include schemas and message envelopes, not only the function body.
        size = len(json.dumps(kwargs, ensure_ascii=False).encode("utf-8"))
        if size > self.request_bytes:
            raise PromptTooLarge(
                f"Complete request is {size} bytes; limit is {self.request_bytes}"
            )


class RequestLedger:
    """Reserve attempts atomically before dispatch; share across all workers."""

    def __init__(self, limit: int = 100):
        if limit < 0:
            raise ValueError("LLM request limit cannot be negative")
        self.limit = limit
        self._lock = threading.Lock()
        self._attempts = 0
        self._exhausted_failures = 0
        self._stopped: Optional[str] = None
        self._events: List[Dict] = []
        self._stages: Dict[str, float] = {}

    def reserve(self) -> int:
        with self._lock:
            if self._stopped:
                raise ProviderUnavailable(self._stopped)
            if self._attempts >= self.limit:
                raise BudgetExhausted(f"LLM attempt limit ({self.limit}) reached")
            self._attempts += 1
            return self._attempts

    @property
    def can_schedule(self) -> bool:
        with self._lock:
            return self._stopped is None and self._attempts < self.limit

    def stop_scheduling(self, reason: str) -> None:
        """Stop new attempts/retries while already dispatched work finishes."""
        with self._lock:
            self._stopped = reason

    def record(
        self,
        attempt: int,
        stage: str,
        elapsed: float,
        response=None,
        error=None,
        error_hint: Optional[str] = None,
    ):
        completion = response if isinstance(response, Completion) else Completion("")
        event = {
            "attempt": attempt,
            "stage": stage,
            "seconds": elapsed,
            "input_tokens": completion.input_tokens,
            "output_tokens": completion.output_tokens,
            "cost_usd": completion.cost_usd,
            "finish_reason": completion.finish_reason,
            "cached_input_tokens": completion.cached_input_tokens,
            "reasoning_output_tokens": completion.reasoning_output_tokens,
            "error": error,
            "error_hint": error_hint,
        }
        with self._lock:
            self._events.append(event)
            if error is None:
                self._exhausted_failures = 0

    def failed_job(self, permanent: bool = False):
        with self._lock:
            self._exhausted_failures += 1
            if permanent or self._exhausted_failures >= 3:
                self._stopped = (
                    "Permanent provider failure"
                    if permanent
                    else "Three consecutive jobs exhausted transient retries"
                )

    @contextmanager
    def stage(self, name: str):
        started = time.monotonic()
        try:
            yield
        finally:
            with self._lock:
                self._stages[name] = (
                    self._stages.get(name, 0.0) + time.monotonic() - started
                )

    def snapshot(self) -> Dict:
        with self._lock:
            events = sorted(self._events, key=lambda e: e["attempt"])
            usage = {}
            for field in (
                "input_tokens",
                "output_tokens",
                "cost_usd",
                "cached_input_tokens",
                "reasoning_output_tokens",
            ):
                known = [e[field] for e in events if e[field] is not None]
                complete = len(known) == self._attempts
                usage[field] = sum(known) if complete else None
                usage[field + "_reported"] = (
                    sum(known) if known else (0 if self._attempts == 0 else None)
                )
                usage[field + "_complete"] = complete
            return {
                "attempts": self._attempts,
                "unfinished_attempts": self._attempts - len(events),
                "limit": self.limit,
                "stop_reason": self._stopped,
                "stages_seconds": dict(self._stages),
                "usage": usage,
                "requests": events,
            }


def permanent_provider_error(error: Exception) -> bool:
    """Classify explicit HTTP/configuration failures without logging secrets."""
    status = error.__dict__.get("status_code")
    response = error.__dict__.get("response")
    if status is None and response is not None:
        status = response.__dict__.get("status_code")
    if status is not None:
        # A bad request (400/422) can be specific to one function's prompt.
        # Stop the invocation only when credentials or the endpoint are unusable.
        return status in (401, 403, 404, 405)
    return isinstance(
        error,
        (
            PermanentProviderError,
            PermissionError,
            ValueError,
            FileNotFoundError,
            ImportError,
        ),
    )
