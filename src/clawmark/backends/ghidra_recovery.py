"""Conservative native signature recovery before exporting decompiler results."""

from typing import Dict, List

from clawmark.backends.ghidra_evidence import address_text


def recover_tail_returns(program, monitor) -> List[Dict]:
    """Retain the return value of an otherwise untyped tail-call wrapper.

    Ghidra can print ``calloc(...); return;`` for a wrapper that ends in a
    native jump to calloc. Every exit must jump to a known function with the
    same return type and calling convention. Ordinary returns, unresolved
    exits, explicit void signatures, and user/imported signatures are left
    untouched. The decompiler then recovers the body using that native type;
    this pass never edits source expressions or supplies call arguments.
    """
    from ghidra.program.model.data import Undefined, VoidDataType
    from ghidra.program.model.symbol import SourceType

    manager = program.getFunctionManager()
    default_convention = program.getCompilerSpec().getDefaultCallingConvention()

    def convention(function):
        return str((function.getCallingConvention() or default_convention).getName())

    pending = []
    for function in manager.getFunctions(True):
        monitor.checkCancelled()
        if (
            function.isThunk()
            or function.hasNoReturn()
            or function.getSignatureSource()
            not in (SourceType.DEFAULT, SourceType.ANALYSIS)
            or not Undefined.isUndefined(function.getReturnType())
        ):
            continue
        body = function.getBody()
        targets = {}
        eligible = True
        for instruction in program.getListing().getInstructions(body, True):
            flow = instruction.getFlowType()
            fallthrough = instruction.getFallThrough()
            if fallthrough is not None and not body.contains(fallthrough):
                eligible = False
                break
            if flow.isCall() and fallthrough is not None:
                continue
            destinations = list(instruction.getFlows())
            if (flow.isTerminal() and not destinations) or flow.isComputed():
                eligible = False
                break
            for destination in destinations:
                if body.contains(destination):
                    continue
                target = manager.getFunctionAt(destination)
                if target is not None and target.isThunk():
                    target = target.getThunkedFunction(True)
                if (
                    target is None
                    or target.hasNoReturn()
                    or convention(target) != convention(function)
                ):
                    eligible = False
                    break
                targets[address_text(destination)] = target
            if not eligible:
                break
        if eligible and targets:
            pending.append((function, targets))

    recovered = []
    # A bounded fixed point also handles small chains of tail wrappers.
    for _ in range(8):
        remaining, changed = [], False
        for function, targets in pending:
            monitor.checkCancelled()
            types = [target.getReturnType() for target in targets.values()]
            if any(
                Undefined.isUndefined(datatype) or isinstance(datatype, VoidDataType)
                for datatype in types
            ):
                remaining.append((function, targets))
                continue
            if not all(types[0].isEquivalent(datatype) for datatype in types[1:]):
                continue
            function.setReturnType(types[0], SourceType.ANALYSIS)
            recovered.append(
                {
                    "address": address_text(function.getEntryPoint()),
                    "return_type": str(types[0].getPathName()),
                    "tail_targets": sorted(targets),
                    "origin": "native_tail_return",
                    "certainty": "inferred",
                }
            )
            changed = True
        if not changed:
            break
        pending = remaining
    return recovered
