"""Static Ghidra evidence export; imported only inside the isolated JVM worker."""

import hashlib
import re
from typing import Dict, Iterable, List


EVIDENCE_SCHEMA = 3
MAX_OPERATIONS = 20000
MAX_REFERENCES = 10000


def constant_return(program, function):
    """Prove a small straight-line constant return using instruction P-code.

    No decompiler expression is trusted as a proof. Unsupported operations
    invalidate their outputs; calls or branches make this analysis unknown.
    """
    state = {}
    returned = False

    def key(node):
        return (
            str(node.getAddress().getAddressSpace().getName()),
            int(node.getOffset()),
            int(node.getSize()),
        )

    def value(node):
        return int(node.getOffset()) if node.isConstant() else state.get(key(node))

    for index, instruction in enumerate(
        program.getListing().getInstructions(function.getBody(), True)
    ):
        if index >= 128:
            return None
        for operation in instruction.getPcode():
            name = str(operation.getMnemonic())
            if name in (
                "CALL",
                "CALLIND",
                "CALLOTHER",
                "BRANCH",
                "BRANCHIND",
                "CBRANCH",
            ):
                return None
            if name == "RETURN":
                returned = True
            output = operation.getOutput()
            if output is None:
                continue
            inputs = [value(node) for node in operation.getInputs()]
            result = None
            if inputs and all(item is not None for item in inputs):
                if name in ("COPY", "INT_ZEXT"):
                    result = inputs[0]
                elif name == "INT_ADD":
                    result = inputs[0] + inputs[1]
                elif name == "INT_SUB":
                    result = inputs[0] - inputs[1]
                elif name == "INT_XOR":
                    result = inputs[0] ^ inputs[1]
                elif name == "INT_AND":
                    result = inputs[0] & inputs[1]
                elif name == "INT_OR":
                    result = inputs[0] | inputs[1]
            destination = key(output)
            space, offset, size = destination
            for stored in list(state):
                if stored[0] == space and max(stored[1], offset) < min(
                    stored[1] + stored[2], offset + size
                ):
                    del state[stored]
            if result is not None:
                state[destination] = result & ((1 << (8 * size)) - 1)
    storage = list(function.getReturn().getVariableStorage().getVarnodes())
    if returned and len(storage) == 1 and value(storage[0]) is not None:
        return {
            "has_value": True,
            "constant": value(storage[0]),
            "bits": int(storage[0].getSize()) * 8,
            "origin": "instruction_pcode",
            "certainty": "confirmed",
        }
    return None


def address_offset(address) -> int:
    """Normalize a Java signed long to the unsigned address used in exports."""
    return int(address.getOffset()) & ((1 << 64) - 1)


def address_text(address) -> str:
    return hex(address_offset(address))


def c_declaration(datatype, name: str = "", depth: int = 0) -> str:
    """Render callback declarators inline, avoiding transient Ghidra type names.

    External prototypes can contain anonymous function types named 'cb' which
    are not in the program type manager, sometimes with different signatures.
    Exporting that name as a typedef would either lose or conflate the types.
    """
    from ghidra.program.model.data import (
        Array,
        Enum,
        FunctionDefinition,
        Pointer,
        Structure,
        Union,
    )

    if depth > 32:
        raise ValueError("Type declarator nesting exceeds 32")
    if isinstance(datatype, Pointer):
        target = datatype.getDataType()
        if target is None:
            return f"void *{name}"
        declarator = (
            f"(*{name})"
            if isinstance(target, (FunctionDefinition, Array))
            else f"*{name}"
        )
        return c_declaration(target, declarator, depth + 1)
    if isinstance(datatype, Array):
        return c_declaration(
            datatype.getDataType(), f"{name}[{datatype.getNumElements()}]", depth + 1
        )
    if isinstance(datatype, FunctionDefinition):
        arguments = [
            c_declaration(argument.getDataType(), "", depth + 1)
            for argument in datatype.getArguments()
        ]
        if datatype.hasVarArgs():
            arguments.append("...")
        return c_declaration(
            datatype.getReturnType(),
            f"{name}({', '.join(arguments) or 'void'})",
            depth + 1,
        )
    prefix = (
        "struct "
        if isinstance(datatype, Structure)
        else "union "
        if isinstance(datatype, Union)
        else "enum "
        if isinstance(datatype, Enum)
        else ""
    )
    return f"{prefix}{datatype.getName()} {name}".strip()


def source_token_spans(tokens: Iterable, code: str) -> Iterable:
    """Align the complete native token stream with Ghidra's printed C."""
    from ghidra.app.decompiler import (
        ClangFieldToken,
        ClangFuncNameToken,
        ClangLabelToken,
        ClangToken,
        ClangTypeToken,
        ClangVariableToken,
    )
    from ghidra.program.model.symbol import IllegalCharCppTransformer

    transformer = IllegalCharCppTransformer()
    cleaned_tokens = (
        ClangFieldToken,
        ClangFuncNameToken,
        ClangLabelToken,
        ClangTypeToken,
        ClangVariableToken,
    )
    cursor = 0
    for token in tokens:
        spelling = str(token.getText())
        # Match DecompileResults' PrettyPrinter, including native names with
        # spaces or punctuation (for example 'operator delete').
        if (
            isinstance(token, cleaned_tokens)
            and token.getSyntaxType() != ClangToken.CONST_COLOR
        ):
            spelling = str(transformer.simplify(spelling))
        if not spelling:
            continue
        position = code.find(spelling, cursor)
        if position < 0 or code[cursor:position].strip():
            raise ValueError("Decompiler tokens do not match the printed source")
        cursor = position + len(spelling)
        yield token, spelling, position, cursor
    if code[cursor:].strip():
        raise ValueError("Decompiler tokens do not cover the printed source")


def source_type_tokens(located: Iterable) -> List[Dict]:
    """Export omitted callback/string types using native identities and spans."""
    from ghidra.app.decompiler import ClangTypeToken
    from ghidra.program.model.data import AbstractStringDataType, FunctionDefinition

    records = {}
    for token, spelling, position, end in located:
        if not isinstance(token, ClangTypeToken):
            continue
        datatype = token.getDataType()
        if not isinstance(datatype, (AbstractStringDataType, FunctionDefinition)):
            continue
        native_path = str(datatype.getPathName())
        base = (
            datatype.getReplacementBaseType()
            if isinstance(datatype, AbstractStringDataType)
            else datatype
        )
        declaration = c_declaration(base, "native_type")
        digest = hashlib.sha256(f"{native_path}\n{declaration}".encode()).hexdigest()[
            :12
        ]
        alias = "ghidra_type_" + re.sub(r"\W", "_", spelling) + "_" + digest
        key = (spelling, alias)
        if key not in records:
            records[key] = {
                "source": spelling,
                "path": native_path,
                "alias": alias,
                "declaration": f"typedef {c_declaration(base, alias)};",
                "origin": "ghidra_type_token",
                "certainty": "inferred",
                "spans": [],
            }
        records[key]["spans"].append([position, end])
    return list(records.values())


def source_object_tokens(program, high, located: Iterable) -> List[Dict]:
    """Declare native byte references whose containing object's extent is unknown.

    Ghidra prints address-taken undefined data as scalars, but its defined-data
    iterator omits them. An incomplete byte array and its first element preserve
    that byte lvalue and pointer arithmetic without inventing an array bound or
    an initializer. Only native global storage in non-code memory qualifies.
    """
    from ghidra.app.decompiler import ClangVariableToken
    from ghidra.program.model.data import Undefined

    records = {}
    for token, spelling, position, end in located:
        if not isinstance(token, ClangVariableToken):
            continue
        symbol = token.getHighSymbol(high)
        if symbol is None or not symbol.isGlobal():
            continue
        datatype = symbol.getDataType()
        if not Undefined.isUndefined(datatype) or datatype.getLength() != 1:
            continue
        storage = list(symbol.getStorage().getVarnodes())
        if len(storage) != 1 or storage[0].getSize() != 1:
            continue
        address = storage[0].getAddress()
        if not address.isMemoryAddress() or address.getAddressSpace() != (
            program.getAddressFactory().getDefaultAddressSpace()
        ):
            continue
        block = program.getMemory().getBlock(address)
        if block is None or block.isExecute():
            continue
        alias = f"ghidra_bytes_at_{address_offset(address):x}"
        key = spelling, alias
        if key not in records:
            qualifier = "" if block.isWrite() else "const "
            records[key] = {
                "source": spelling,
                "alias": alias,
                "address": address_text(address),
                "address_space": str(address.getAddressSpace().getName()),
                "declaration": f"extern {qualifier}unsigned char {alias}[];",
                "extent": None,
                "origin": "ghidra_global_token",
                "certainty": "inferred",
                "spans": [],
            }
        records[key]["spans"].append([position, end])
    return list(records.values())


def native_call(program, site, destination, kind) -> Dict:
    """Describe a call destination established by a native instruction reference."""
    target = program.getFunctionManager().getFunctionAt(destination)
    thunk = target.getThunkedFunction(True) if target and target.isThunk() else None
    resolved = thunk or target
    return {
        "site": address_text(site),
        "target": address_text(destination),
        "name": str(target.getName()) if target else None,
        "resolved_name": str(resolved.getName()) if resolved else None,
        "external": bool(resolved and resolved.isExternal()),
        "kind": "tail" if kind.isJump() else "direct",
        "origin": "instruction_reference",
        "certainty": "confirmed",
    }


def source_call_tokens(located: Iterable, code: str, sites: Dict) -> List[Dict]:
    """Bind each printed call to its own native instruction, including overloads."""
    from ghidra.app.decompiler import ClangFuncNameToken
    from ghidra.program.model.pcode import PcodeOp
    from clawmark.reconstruction.symbols import native_name_before

    records = []
    for token, spelling, position, end in located:
        if not isinstance(token, ClangFuncNameToken):
            continue
        operation = token.getPcodeOp()
        if operation is None or operation.getOpcode() != PcodeOp.CALL:
            continue
        site = address_text(operation.getSeqnum().getTarget())
        call = sites.get(site)
        target = address_text(operation.getInput(0).getAddress())
        if call is None or call["target"] != target:
            continue
        if re.search(r"(?:\.|->)\s*$", code[:position]):
            # A receiver expression would need separate, typed lowering.
            continue
        span = native_name_before(code[:end])
        if span is None or span[0] > position:
            continue
        records.append(
            {
                "source": code[span[0] : end],
                "spans": [[span[0], end]],
                "site": site,
                "target": target,
                "origin": "ghidra_call_token",
                "certainty": "confirmed",
            }
        )
    return records


def varnode_record(node) -> Dict:
    return {
        "kind": "constant"
        if node.isConstant()
        else str(node.getAddress().getAddressSpace().getName()),
        "offset": int(node.getOffset()) & ((1 << 64) - 1),
        "size": int(node.getSize()),
    }


def type_layouts(program) -> Dict:
    from ghidra.program.model.data import Composite

    result = {}
    for datatype in program.getDataTypeManager().getAllDataTypes():
        if not isinstance(datatype, Composite):
            continue
        result[str(datatype.getPathName())] = {
            "name": str(datatype.getName()),
            "size": int(datatype.getLength()),
            "alignment": int(datatype.getAlignment()),
            "fields": [
                {
                    "name": str(field.getFieldName() or field.getDefaultFieldName()),
                    "offset": int(field.getOffset()),
                    "size": int(field.getLength()),
                    "type": str(field.getDataType().getPathName()),
                }
                for field in datatype.getDefinedComponents()
            ],
            "origin": "ghidra_type_recovery",
            "certainty": "inferred",
        }
    return result


def function_evidence(
    program, function, result, *, normalized: bool = False, source: str = ""
) -> Dict:
    """Retain native sites and typed P-code operands without another decompile."""
    from ghidra.program.model.pcode import PcodeOp

    packet = {
        "schema_version": EVIDENCE_SCHEMA,
        "address": address_text(function.getEntryPoint()),
        "origin": "ghidra",
        "mode": "normalized" if normalized else "basic",
        "calls": [],
        "references": [],
        "operations": [],
        "types": [],
        "memory_accesses": [],
        "returns": [],
        "gaps": [],
    }
    listing = program.getListing()
    for instruction in listing.getInstructions(function.getBody(), True):
        site = address_text(instruction.getAddress())
        for reference in instruction.getReferencesFrom():
            kind = reference.getReferenceType()
            destination = reference.getToAddress()
            if kind.isCall() or (
                kind.isJump() and not function.getBody().contains(destination)
            ):
                packet["calls"].append(
                    native_call(program, instruction.getAddress(), destination, kind)
                )
            elif kind.isData():
                symbol = program.getSymbolTable().getPrimarySymbol(destination)
                data = listing.getDataContaining(destination)
                packet["references"].append(
                    {
                        "site": site,
                        "address": address_text(destination),
                        "name": str(symbol.getName()) if symbol else None,
                        "type": str(data.getDataType().getPathName()) if data else None,
                    }
                )
            if len(packet["references"]) + len(packet["calls"]) >= MAX_REFERENCES:
                break
        if len(packet["references"]) + len(packet["calls"]) >= MAX_REFERENCES:
            packet["gaps"].append(
                {"kind": "limit", "reason": "reference limit", "site": site}
            )
            break
    high = result.getHighFunction()
    if high is None:
        packet["gaps"].append(
            {"kind": "unavailable", "reason": "HighFunction unavailable"}
        )
        return packet
    selected = {
        PcodeOp.CALL,
        PcodeOp.CALLIND,
        PcodeOp.RETURN,
        PcodeOp.LOAD,
        PcodeOp.STORE,
    }
    sites = {call["site"]: call for call in packet["calls"]}
    for index, operation in enumerate(high.getPcodeOps()):
        if index >= MAX_OPERATIONS:
            packet["gaps"].append({"kind": "limit", "reason": "P-code operation limit"})
            break
        opcode = operation.getOpcode()
        if not normalized and opcode not in selected:
            continue
        site = address_text(operation.getSeqnum().getTarget())
        inputs = [varnode_record(node) for node in operation.getInputs()]
        output = operation.getOutput()
        if normalized:
            packet["operations"].append(
                {
                    "site": site,
                    "opcode": str(operation.getMnemonic()),
                    "inputs": inputs,
                    "output": varnode_record(output) if output else None,
                    "origin": "normalized_pcode",
                    "certainty": "inferred",
                }
            )
        elif opcode in (PcodeOp.LOAD, PcodeOp.STORE):
            packet["memory_accesses"].append(
                {
                    "site": site,
                    "kind": "load" if opcode == PcodeOp.LOAD else "store",
                    "size": int(output.getSize())
                    if opcode == PcodeOp.LOAD
                    else inputs[-1]["size"],
                    "origin": "high_pcode",
                    "certainty": "inferred",
                }
            )
        elif opcode == PcodeOp.RETURN:
            packet["returns"].append(
                {
                    "site": site,
                    "values": inputs[1:],
                    "origin": "high_pcode",
                    "certainty": "inferred",
                }
            )
        if opcode in (PcodeOp.CALL, PcodeOp.CALLIND):
            # The decompiler can follow a shared tail beyond the function's
            # listed address ranges. Retain those calls only when the actual
            # instruction reference agrees with the direct P-code target.
            if (
                opcode == PcodeOp.CALL
                and site not in sites
                and len(packet["calls"]) + len(packet["references"]) < MAX_REFERENCES
            ):
                instruction = listing.getInstructionAt(
                    operation.getSeqnum().getTarget()
                )
                if instruction is not None:
                    destination = operation.getInput(0).getAddress()
                    for reference in instruction.getReferencesFrom():
                        kind = reference.getReferenceType()
                        if (
                            kind.isCall() or kind.isJump()
                        ) and reference.getToAddress() == destination:
                            call = native_call(
                                program, instruction.getAddress(), destination, kind
                            )
                            call["outside_function_body"] = True
                            packet["calls"].append(call)
                            sites[site] = call
                            break
            if site in sites:
                sites[site]["high_pcode_present"] = True
                sites[site]["arguments"] = inputs[1:]
            else:
                packet["gaps"].append(
                    {
                        "kind": "unresolved_call",
                        "site": site,
                        "reason": "P-code call has no direct instruction target",
                    }
                )
    packet["types"] = sorted(
        {
            str(symbol.getDataType().getPathName())
            for symbol in high.getLocalSymbolMap().getSymbols()
        }
    )
    if not normalized:
        from ghidra.app.decompiler import ClangFuncNameToken
        from java.util import ArrayList

        tokens = ArrayList()
        markup = result.getCCodeMarkup()
        if markup is not None:
            markup.flatten(tokens)
            for token in tokens:
                if isinstance(token, ClangFuncNameToken):
                    operation = token.getPcodeOp()
                    if operation is not None:
                        call = sites.get(
                            address_text(operation.getSeqnum().getTarget())
                        )
                        if call is not None:
                            call["source_token"] = str(token.getText())
            if source:
                try:
                    located = list(source_token_spans(tokens, source))
                    packet["source_types"] = source_type_tokens(located)
                    packet["source_objects"] = source_object_tokens(
                        program, high, located
                    )
                    packet["source_calls"] = source_call_tokens(located, source, sites)
                    packet["source_sha256"] = hashlib.sha256(
                        source.encode()
                    ).hexdigest()
                except (ValueError, AttributeError) as error:
                    packet["gaps"].append(
                        {"kind": "source_export", "reason": str(error)}
                    )
    if normalized:
        blocks = list(high.getBasicBlocks())
        packet["cfg"] = [
            {
                "index": int(block.getIndex()),
                "successors": [
                    int(block.getOut(i).getIndex()) for i in range(block.getOutSize())
                ],
            }
            for block in blocks
        ]
    else:
        established_return = constant_return(program, function)
        if established_return is not None:
            packet["confirmed_return"] = established_return
    return packet
