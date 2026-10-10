"""Bounded native recovery for overlapping inferred stack inputs."""

import math
import time
from typing import Dict, Tuple


STACK_INPUT_ERRORS = (
    "Low-level Error: Cannot properly adjust input varnodes",
    "Low-level Error: Overlapping input varnodes",
)


def _explicit_stack_memory(decompiler) -> None:
    """Keep the configured options, disabling only stack-variable conversion.

    Ghidra 12.1.3 exposes this native action through its options protocol, but
    DecompileOptions has no public setter for it. The pinned Java interface's
    protected process field is used only to send the normal packed options.
    No program, function body, signature, or variable storage is modified.
    """
    from jpype import JProxy
    from ghidra.program.model.pcode import (
        AttributeId,
        ElementId,
        PatchPackedEncode,
        StringIngest,
    )

    encoder = PatchPackedEncode()
    encoder.clear()

    def close_element(element):
        if element == ElementId.ELEM_OPTIONSLIST:
            encoder.openElement(ElementId.ELEM_CURRENTACTION)
            for parameter, content in (
                (ElementId.ELEM_PARAM1, decompiler.getSimplificationStyle()),
                (ElementId.ELEM_PARAM2, "stackvars"),
                (ElementId.ELEM_PARAM3, "off"),
            ):
                encoder.openElement(parameter)
                encoder.writeString(AttributeId.ATTRIB_CONTENT, content)
                encoder.closeElement(parameter)
            encoder.closeElement(ElementId.ELEM_CURRENTACTION)
        encoder.closeElement(element)

    proxy = JProxy(
        "ghidra.program.model.pcode.Encoder",
        dict={
            "openElement": encoder.openElement,
            "closeElement": close_element,
            "writeBool": encoder.writeBool,
            "writeSignedInteger": encoder.writeSignedInteger,
            "writeUnsignedInteger": encoder.writeUnsignedInteger,
            "writeString": encoder.writeString,
            "writeStringIndexed": encoder.writeStringIndexed,
            "writeSpace": encoder.writeSpace,
            "writeOpcode": encoder.writeOpcode,
        },
    )
    # setOptions resets native defaults. Include the complete existing options
    # in the same packet so readonly, casts, conventions, and limits survive.
    decompiler.getOptions().encode(proxy, decompiler)
    field = decompiler.getClass().getDeclaredField("decompProcess")
    field.setAccessible(True)
    response = StringIngest()
    field.get(decompiler).sendCommand1Param("setOptions", encoder, response)
    if str(response) != "t":
        raise RuntimeError("Ghidra rejected explicit stack-memory recovery options")


def decompile_with_stack_recovery(decompiler, function, seconds: int, monitor) -> Tuple:
    """Retry only the two known native failures, within the original deadline."""
    started = time.monotonic()
    result = decompiler.decompileFunction(function, seconds, monitor)
    error = str(result.getErrorMessage()).strip()
    remaining = seconds - math.ceil(time.monotonic() - started)
    if (
        result.decompileCompleted()
        or error not in STACK_INPUT_ERRORS
        or remaining < 1
        or monitor.isCancelled()
    ):
        return result, {}

    try:
        _explicit_stack_memory(decompiler)
        decompiler.flushCache()
        result = decompiler.decompileFunction(function, remaining, monitor)
    finally:
        # Every following function uses the normal analysis again, including
        # after a rejected recovery, native timeout, or interruption.
        if not decompiler.setOptions(decompiler.getOptions()):
            raise RuntimeError("Ghidra could not restore normal decompiler options")
        decompiler.flushCache()
    recovery: Dict = (
        {
            "strategy": "explicit_stack_memory",
            "initial_error": error,
            "disabled_actions": ["stackvars"],
            "attempts": 2,
        }
        if result.decompileCompleted()
        else {}
    )
    return result, recovery
