"""Static Ghidra evidence export; imported only inside the isolated JVM worker."""

import hashlib
import re
from typing import Dict, Iterable, List


EVIDENCE_SCHEMA = 6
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


def source_type_tokens(located: Iterable, callbacks: Dict) -> List[Dict]:
    """Export omitted callback/string types using native identities and spans."""
    from ghidra.app.decompiler import ClangTypeToken, ClangVariableDecl
    from ghidra.program.model.data import AbstractStringDataType, FunctionDefinition

    records = {}
    for token, spelling, position, end in located:
        if not isinstance(token, ClangTypeToken):
            continue
        parent = token.Parent()
        callback = None
        if isinstance(parent, ClangVariableDecl) and spelling in (
            "code",
            "undefined",
            "undefined1",
            "void",
        ):
            callback = callbacks.get(parent.getHighVariable())
            if callback is not None:
                callback = {**callback, "kind": "indirect_call_declaration"}
        elif spelling == "code":
            callback = indirect_call_type(token)
        if callback is not None:
            key = (spelling, callback["alias"], callback["kind"])
            if key not in records:
                records[key] = {"source": spelling, **callback, "spans": []}
            records[key]["spans"].append([position, end])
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


def indirect_call_type(token) -> Dict | None:
    """Recover one code cast from the native call's argument/return types.

    Only follow transparent result wrappers in the enclosing statement. Do
    not guess a shared prototype for every use of Ghidra's generic `code`.
    """
    from ghidra.app.decompiler import ClangStatement, ClangTypeToken
    from ghidra.program.model.pcode import PcodeOp
    from java.util import ArrayList

    parent = token.Parent()
    while parent is not None and not isinstance(parent, ClangStatement):
        parent = parent.Parent()
    if parent is None:
        return None
    tokens = ArrayList()
    parent.flatten(tokens)
    if (
        sum(
            isinstance(item, ClangTypeToken) and str(item.getText()) == "code"
            for item in tokens
        )
        != 1
    ):
        return None
    operation = parent.getPcodeOp()
    for _ in range(8):
        if operation is None:
            return None
        opcode = operation.getOpcode()
        if opcode == PcodeOp.CALLIND:
            break
        if opcode in (PcodeOp.COPY, PcodeOp.CAST):
            node = operation.getInput(0)
        elif opcode == PcodeOp.RETURN and operation.getNumInputs() == 2:
            node = operation.getInput(1)
        elif opcode == PcodeOp.STORE:
            node = operation.getInput(2)
        else:
            return None
        operation = node.getDef()
    else:
        return None
    return callback_type(operation)


def callback_type(operation) -> Dict | None:
    """Describe exactly the native operands of one indirect call."""
    from ghidra.program.model.data import Array, FunctionDefinition

    arguments = []
    for index in range(1, operation.getNumInputs()):
        node = operation.getInput(index)
        high = node.getHigh()
        if high is None or isinstance(high.getDataType(), (Array, FunctionDefinition)):
            return None
        arguments.append(c_declaration(high.getDataType()))
    output = operation.getOutput()
    if output is not None:
        high = output.getHigh()
        if high is None or isinstance(high.getDataType(), (Array, FunctionDefinition)):
            return None
        return_type = high.getDataType()
    else:
        return_type = None

    def declaration(name: str) -> str:
        signature = f"{name}({', '.join(arguments) or 'void'})"
        return (
            c_declaration(return_type, signature)
            if return_type is not None
            else f"void {signature}"
        )

    digest = hashlib.sha256(declaration("native_callback").encode()).hexdigest()[:12]
    alias = "ghidra_callback_" + digest
    return {
        "alias": alias,
        "declaration": f"typedef {declaration(alias)};",
        "kind": "indirect_call",
        "site": address_text(operation.getSeqnum().getTarget()),
        "origin": "ghidra_call_types",
        "certainty": "inferred",
    }


def callback_variable_types(high) -> Dict:
    """Infer an untyped callback only when every call through it agrees.

    HighVariable identities distinguish scopes and storage, even when two
    symbols have the same printed name. A partial operation walk cannot
    establish agreement, so oversized functions retain their original types.
    """
    from ghidra.program.model.data import Pointer, Undefined, VoidDataType
    from ghidra.program.model.pcode import PcodeOp

    callbacks = {}
    for index, operation in enumerate(high.getPcodeOps()):
        if index >= MAX_OPERATIONS:
            return {}
        if operation.getOpcode() != PcodeOp.CALLIND:
            continue
        node = operation.getInput(0)
        # A cast to Ghidra's generic `code *` can introduce a temporary high
        # variable. Bind a declaration to the original variable, crossing
        # only width-preserving copies/casts, never loads or arithmetic.
        for _ in range(8):
            variable = node.getHigh()
            if variable is not None and variable.getSymbol() is not None:
                break
            definition = node.getDef()
            if definition is None or definition.getOpcode() not in (
                PcodeOp.COPY,
                PcodeOp.CAST,
            ):
                break
            original = definition.getInput(0)
            if original.getSize() != node.getSize():
                break
            node = original
        variable = node.getHigh()
        if variable is None:
            continue
        datatype = variable.getDataType()
        if not isinstance(datatype, Pointer):
            continue
        pointee = datatype.getDataType()
        if pointee is not None and not (
            (Undefined.isUndefined(pointee) and pointee.getLength() == 1)
            or isinstance(pointee, VoidDataType)
        ):
            continue
        callback = callback_type(operation)
        if variable in callbacks:
            previous = callbacks[variable]
            if (
                previous is None
                or callback is None
                or previous["alias"] != callback["alias"]
            ):
                callbacks[variable] = None
        else:
            callbacks[variable] = callback
    return callbacks


def source_global_tokens(
    program, high, located: Iterable, code: str, callbacks: Dict
) -> List[Dict]:
    """Bind typed global lvalues by address, including qualified C++ names."""
    from ghidra.app.decompiler import ClangVariableToken
    from ghidra.program.model.data import Undefined
    from clawmark.reconstruction.symbols import native_name_before
    from clawmark.reconstruction.writer import LIBC_GLOBALS

    records = {}
    for token, spelling, position, end in located:
        if not isinstance(token, ClangVariableToken):
            continue
        symbol = token.getHighSymbol(high)
        if symbol is None or not symbol.isGlobal():
            continue
        datatype = symbol.getDataType()
        # The existing byte-view exporter handles unknown single-byte extents.
        if datatype.getLength() < 1 or (
            Undefined.isUndefined(datatype) and datatype.getLength() == 1
        ):
            continue
        storage = list(symbol.getStorage().getVarnodes())
        if len(storage) != 1:
            continue
        address = storage[0].getAddress()
        if (
            not address.isMemoryAddress()
            or address.getAddressSpace()
            != program.getAddressFactory().getDefaultAddressSpace()
        ):
            continue
        block = program.getMemory().getBlock(address)
        if block is None or block.isExecute():
            continue
        span = native_name_before(code[:end])
        if (
            span is None
            or span[0] > position
            or re.search(r"(?:\.|->)\s*$", code[: span[0]])
        ):
            continue
        source = code[span[0] : end]
        if source in LIBC_GLOBALS:
            continue
        native_path = str(datatype.getPathName())
        shape = c_declaration(datatype, "native_storage")
        callback = callbacks.get(token.getHighVariable())
        if callback is not None:
            shape = callback["declaration"].replace(
                callback["alias"] + "(", "(*native_storage)(", 1
            )
        digest = hashlib.sha256(f"{native_path}\n{shape}".encode()).hexdigest()[:12]
        type_alias = "ghidra_storage_type_" + digest
        alias = f"ghidra_global_at_{address_offset(address):x}_{digest}"
        key = source, alias
        if key not in records:
            records[key] = {
                "source": source,
                "alias": alias,
                "type_alias": type_alias,
                "declaration": (
                    callback["declaration"].replace(
                        callback["alias"] + "(", f"(*{type_alias})(", 1
                    )
                    if callback is not None
                    else f"typedef {c_declaration(datatype, type_alias)};"
                ),
                "address": address_text(address),
                "size": int(datatype.getLength()),
                "readonly": not block.isWrite(),
                "origin": "ghidra_typed_global_token",
                "certainty": "inferred",
                **({"call_site": callback["site"]} if callback else {}),
                "spans": [],
            }
        records[key]["spans"].append([span[0], end])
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


def source_register_tokens(program, located: Iterable) -> List[Dict]:
    """Bind an unnamed input stack register to the existing symbolic frame.

    Require native register identity and pointer width. Other registers and
    values modified inside the function remain unresolved; their spelling
    alone cannot establish a value or a stack-frame relationship.
    """
    from ghidra.app.decompiler import ClangVariableToken

    stack = program.getCompilerSpec().getStackPointer()
    if stack is None:
        return []
    width = program.getDataTypeManager().getDataOrganization().getPointerSize()
    records = {}
    for token, spelling, position, end in located:
        if not isinstance(token, ClangVariableToken) or not re.fullmatch(
            r"register0x[0-9a-fA-F]+", spelling
        ):
            continue
        node = token.getVarnode()
        if (
            node is None
            or not node.isInput()
            or node.getAddress() != stack.getAddress()
            or node.getSize() != width
        ):
            continue
        if spelling not in records:
            records[spelling] = {
                "source": spelling,
                "alias": "__frame_base",
                "register": str(stack.getName()),
                "size": int(width),
                "origin": "ghidra_input_stack_pointer",
                "certainty": "confirmed",
                "spans": [],
            }
        records[spelling]["spans"].append([position, end])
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


def source_function_reference_tokens(
    program, high, located: Iterable, code: str, references: List[Dict]
) -> List[Dict]:
    """Bind address-taken functions using native symbol storage and references.

    Ghidra's function shell symbols can use one-byte storage, including overloaded
    destructors passed as callbacks. They identify function entries, not byte
    objects. Require an agreeing instruction reference before binding the token.
    """
    from ghidra.app.decompiler import ClangVariableToken
    from clawmark.reconstruction.symbols import native_name_before

    referenced = {}
    for reference in references:
        referenced.setdefault(reference["address"], []).append(reference["site"])
    records = []
    for token, spelling, position, end in located:
        if not isinstance(token, ClangVariableToken):
            continue
        symbol = token.getHighSymbol(high)
        if symbol is None or not symbol.isGlobal():
            continue
        storage = list(symbol.getStorage().getVarnodes())
        if len(storage) != 1:
            continue
        address = storage[0].getAddress()
        if (
            address.getAddressSpace()
            != program.getAddressFactory().getDefaultAddressSpace()
            or program.getFunctionManager().getFunctionAt(address) is None
            or address_text(address) not in referenced
        ):
            continue
        span = native_name_before(code[:end])
        if (
            span is None
            or span[0] > position
            or re.search(r"(?:\.|->)\s*$", code[: span[0]])
        ):
            continue
        target = address_text(address)
        records.append(
            {
                "source": code[span[0] : end],
                "spans": [[span[0], end]],
                "target": target,
                "sites": referenced[target],
                "origin": "ghidra_function_reference_token",
                "certainty": "confirmed",
            }
        )
    return records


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
                sites[site]["high_il_present"] = True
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
                    callbacks = callback_variable_types(high)
                    # Publish token bindings atomically with their digest. A
                    # later unsupported token must not leave partial bindings.
                    bindings = {
                        "source_types": source_type_tokens(located, callbacks),
                        "source_objects": source_object_tokens(program, high, located),
                        "source_globals": source_global_tokens(
                            program, high, located, source, callbacks
                        ),
                        "source_registers": source_register_tokens(program, located),
                        "source_calls": source_call_tokens(located, source, sites),
                        "source_function_references": source_function_reference_tokens(
                            program, high, located, source, packet["references"]
                        ),
                        "source_sha256": hashlib.sha256(source.encode()).hexdigest(),
                    }
                    packet.update(bindings)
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
