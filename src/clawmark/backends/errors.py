"""Shared typed failures for application and native adapter boundaries."""

from clawmark.backends.binaryninja_bridge.errors import (
    BackendError as BackendError,
    BackendProtocolError as BackendProtocolError,
    Cancelled as Cancelled,
    ErrorCategory as ErrorCategory,
    InvalidSettings as InvalidSettings,
    MissingTool as MissingTool,
    ResourceLimit as ResourceLimit,
    UnsupportedOperation as UnsupportedOperation,
    UnsupportedTarget as UnsupportedTarget,
    failure_details as failure_details,
    remote_error as remote_error,
)
