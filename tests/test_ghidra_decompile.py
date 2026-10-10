"""Offline contracts for native stack-input recovery and option restoration."""

import sys
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from clawmark.backends.ghidra_decompile import (
    STACK_INPUT_ERRORS,
    _explicit_stack_memory,
    decompile_with_stack_recovery,
)


def native_result(completed: bool, error: str = ""):
    return SimpleNamespace(
        decompileCompleted=lambda: completed,
        getErrorMessage=lambda: error,
    )


class NativeDecompileRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.decompiler = Mock()
        self.monitor = Mock()
        self.monitor.isCancelled.return_value = False
        self.function = object()

    def test_known_failures_retry_once_and_restore_normal_options(self):
        for error in STACK_INPUT_ERRORS:
            with self.subTest(error=error):
                failed, recovered = (
                    native_result(False, "\n" + error),
                    native_result(True),
                )
                self.decompiler.reset_mock()
                self.decompiler.decompileFunction.side_effect = [failed, recovered]
                with (
                    patch(
                        "clawmark.backends.ghidra_decompile._explicit_stack_memory"
                    ) as options,
                    patch(
                        "clawmark.backends.ghidra_decompile.time.monotonic",
                        side_effect=[0, 1],
                    ),
                ):
                    result, recovery = decompile_with_stack_recovery(
                        self.decompiler, self.function, 60, self.monitor
                    )
                self.assertIs(result, recovered)
                self.assertEqual(recovery["strategy"], "explicit_stack_memory")
                self.assertEqual(recovery["initial_error"], error)
                self.assertEqual(recovery["disabled_actions"], ["stackvars"])
                self.assertEqual(
                    self.decompiler.decompileFunction.call_args_list,
                    [
                        call(self.function, 60, self.monitor),
                        call(self.function, 59, self.monitor),
                    ],
                )
                options.assert_called_once_with(self.decompiler)
                self.decompiler.setOptions.assert_called_once_with(
                    self.decompiler.getOptions.return_value
                )

    def test_normal_results_timeouts_and_other_native_errors_are_not_retried(self):
        for result in (
            native_result(True),
            native_result(False, "Decompiler timed out"),
            native_result(False, "Low-level Error: Unable to follow flow"),
        ):
            with self.subTest(error=result.getErrorMessage()):
                self.decompiler.reset_mock()
                self.decompiler.decompileFunction.return_value = result
                with patch(
                    "clawmark.backends.ghidra_decompile._explicit_stack_memory"
                ) as options:
                    returned, recovery = decompile_with_stack_recovery(
                        self.decompiler, self.function, 60, self.monitor
                    )
                self.assertIs(returned, result)
                self.assertEqual(recovery, {})
                self.decompiler.decompileFunction.assert_called_once()
                self.decompiler.setOptions.assert_not_called()
                options.assert_not_called()

    def test_deadline_and_cancellation_prevent_recovery(self):
        failed = native_result(False, STACK_INPUT_ERRORS[0])
        self.decompiler.decompileFunction.return_value = failed
        for elapsed, cancelled in ((60, False), (1, True)):
            with self.subTest(elapsed=elapsed, cancelled=cancelled):
                self.monitor.isCancelled.return_value = cancelled
                self.decompiler.reset_mock()
                with (
                    patch(
                        "clawmark.backends.ghidra_decompile._explicit_stack_memory"
                    ) as options,
                    patch(
                        "clawmark.backends.ghidra_decompile.time.monotonic",
                        side_effect=[0, elapsed],
                    ),
                ):
                    returned, recovery = decompile_with_stack_recovery(
                        self.decompiler, self.function, 60, self.monitor
                    )
                self.assertIs(returned, failed)
                self.assertEqual(recovery, {})
                options.assert_not_called()

    def test_failed_retry_retains_failure_and_restores_options(self):
        failed = native_result(False, STACK_INPUT_ERRORS[0])
        retry_failed = native_result(False, "native recovery failed")
        self.decompiler.decompileFunction.side_effect = [failed, retry_failed]
        with patch("clawmark.backends.ghidra_decompile._explicit_stack_memory"):
            result, recovery = decompile_with_stack_recovery(
                self.decompiler, self.function, 60, self.monitor
            )
        self.assertIs(result, retry_failed)
        self.assertEqual(recovery, {})
        self.decompiler.setOptions.assert_called_once()

    def test_retry_exception_restores_options_and_propagates(self):
        self.decompiler.decompileFunction.side_effect = [
            native_result(False, STACK_INPUT_ERRORS[0]),
            TimeoutError("fixture native timeout"),
        ]
        with (
            patch("clawmark.backends.ghidra_decompile._explicit_stack_memory"),
            self.assertRaisesRegex(TimeoutError, "fixture native timeout"),
        ):
            decompile_with_stack_recovery(
                self.decompiler, self.function, 60, self.monitor
            )
        self.decompiler.setOptions.assert_called_once()

    def test_rejected_option_restoration_stops_the_session(self):
        self.decompiler.decompileFunction.side_effect = [
            native_result(False, STACK_INPUT_ERRORS[0]),
            native_result(True),
        ]
        self.decompiler.setOptions.return_value = False
        with (
            patch("clawmark.backends.ghidra_decompile._explicit_stack_memory"),
            self.assertRaisesRegex(RuntimeError, "restore normal decompiler options"),
        ):
            decompile_with_stack_recovery(
                self.decompiler, self.function, 60, self.monitor
            )

    def test_recovery_packet_preserves_existing_options_and_only_disables_stackvars(
        self,
    ):
        elements = SimpleNamespace(
            ELEM_OPTIONSLIST="optionslist",
            ELEM_CURRENTACTION="currentaction",
            ELEM_PARAM1="param1",
            ELEM_PARAM2="param2",
            ELEM_PARAM3="param3",
        )
        events = []
        encoder = Mock()
        encoder.openElement.side_effect = lambda element: events.append(
            ("open", element)
        )
        encoder.closeElement.side_effect = lambda element: events.append(
            ("close", element)
        )
        encoder.writeString.side_effect = lambda attribute, value: events.append(
            ("value", value)
        )

        def encode_existing(proxy, decompiler):
            proxy.openElement("optionslist")
            for name, value in (("readonly", "off"), ("conventionprinting", "off")):
                proxy.openElement(name)
                proxy.writeString("content", value)
                proxy.closeElement(name)
            proxy.closeElement("optionslist")

        self.decompiler.getOptions.return_value.encode.side_effect = encode_existing
        self.decompiler.getSimplificationStyle.return_value = "decompile"
        with patch.dict(
            sys.modules,
            {
                "jpype": SimpleNamespace(
                    JProxy=lambda interface, dict: SimpleNamespace(**dict)
                ),
                "ghidra.program.model.pcode": SimpleNamespace(
                    AttributeId=SimpleNamespace(ATTRIB_CONTENT="content"),
                    ElementId=elements,
                    PatchPackedEncode=lambda: encoder,
                    StringIngest=lambda: "t",
                ),
            },
        ):
            _explicit_stack_memory(self.decompiler)
        self.assertIn(("open", "readonly"), events)
        self.assertIn(("open", "conventionprinting"), events)
        self.assertEqual(
            [value for kind, value in events if kind == "value"],
            ["off", "off", "decompile", "stackvars", "off"],
        )
        self.assertEqual(events[-1], ("close", "optionslist"))
        self.decompiler.getClass.return_value.getDeclaredField.return_value.get.return_value.sendCommand1Param.assert_called_once_with(
            "setOptions", encoder, "t"
        )
