"""Dependency-free failure contract, also copied into the isolated GUI plugin.

All adapters import this contract through clawmark.backends.errors. Keeping the
wire implementation here lets the GUI use precisely the same categories without
installing ClawMark or its model/native dependencies into the GUI interpreter.
"""

from enum import Enum
import subprocess
from typing import Dict, Optional


class ErrorCategory(str, Enum):
    MISSING_TOOL = "missing_tool"
    INVALID_SETTINGS = "invalid_settings"
    UNSUPPORTED_TARGET = "unsupported_target"
    UNSUPPORTED_OPERATION = "unsupported_operation"
    CANCELLED = "cancelled"
    RESOURCE_LIMIT = "resource_limit"
    ANALYSIS_FAILURE = "analysis_failure"


class BackendError(RuntimeError):
    category = ErrorCategory.ANALYSIS_FAILURE
    default_code = None

    def __init__(self, message: str, *, code: Optional[str] = None):
        super().__init__(message)
        self.code = code or self.default_code or self.category.value


class MissingTool(BackendError):
    category = ErrorCategory.MISSING_TOOL


class BackendProtocolError(BackendError, ValueError):
    """Malformed or expired protocol state; retains historical ValueError catches."""


class InvalidSettings(BackendError, ValueError):
    category = ErrorCategory.INVALID_SETTINGS


class UnsupportedTarget(BackendError, ValueError):
    category = ErrorCategory.UNSUPPORTED_TARGET


class UnsupportedOperation(BackendError, ValueError):
    category = ErrorCategory.UNSUPPORTED_OPERATION


class Cancelled(BackendError, InterruptedError):
    category = ErrorCategory.CANCELLED


class ResourceLimit(BackendError, TimeoutError):
    category = ErrorCategory.RESOURCE_LIMIT


_ERROR_TYPES = {
    error.category.value: error
    for error in (
        BackendError,
        MissingTool,
        InvalidSettings,
        UnsupportedTarget,
        UnsupportedOperation,
        Cancelled,
        ResourceLimit,
    )
}


def failure_details(error: BaseException) -> Dict[str, str]:
    """Classify known exception types, never substrings of native messages."""
    if isinstance(error, BackendError):
        return {"category": error.category.value, "code": error.code}
    if isinstance(error, (KeyboardInterrupt, InterruptedError)):
        category = ErrorCategory.CANCELLED
    elif isinstance(error, (TimeoutError, subprocess.TimeoutExpired, MemoryError)):
        category = ErrorCategory.RESOURCE_LIMIT
    elif isinstance(error, (ImportError, FileNotFoundError)):
        category = ErrorCategory.MISSING_TOOL
    else:
        category = ErrorCategory.ANALYSIS_FAILURE
    return {"category": category.value, "code": category.value}


def remote_error(response: Dict, prefix: str = "") -> BackendError:
    details = response.get("failure")
    if not isinstance(details, dict):
        details = {}
    category = details.get("category")
    error_type = (
        _ERROR_TYPES.get(category, BackendError)
        if isinstance(category, str)
        else BackendError
    )
    code = details.get("code")
    return error_type(
        prefix + str(response.get("error", "Native operation failed")),
        code=code if isinstance(code, str) else None,
    )
