"""Static Binary Ninja facts, with native identities and source-token evidence.

Only functions called by the GUI server import the licensed native API. The
remaining application sees plain JSON and never depends on a live BinaryView.
"""

import hashlib
import re
from typing import Dict, Optional


def declaration(datatype, name: str) -> str:
    return (
        datatype.get_string_before_name()
        + " "
        + name
        + datatype.get_string_after_name()
    ).strip()


def binary_info(view) -> Dict:
    arch = view.arch.name
    architecture = (
        "arm"
        if arch.startswith(("arm", "thumb"))
        else "aarch64"
        if arch.startswith("aarch64")
        else arch
    )
    platform = view.platform.name
    info = {
        "architecture": architecture,
        "bits": view.address_size * 8,
        "endianness": "little" if view.endianness.name == "LittleEndian" else "big",
        "format": view.view_type.lower(),
        "language_id": arch,
        "compiler_spec": platform,
        "image_base": hex(view.start),
        "entry_point": hex(view.entry_point),
        "entry_point_origin": "binaryninja_loader",
        "byte_coverage_basis": "native_address_ranges",
    }
    if architecture in ("x86", "x86_64", "arm", "aarch64"):
        info["abi"] = {
            "pointer_size": view.address_size,
            "int_size": 4,
            "long_size": 4 if "windows" in platform else view.address_size,
        }
    return info


def structure_declaration(datatype, name: str) -> Optional[str]:
    """Encode recorded member offsets, gaps and alignment, never guessed fields.

    Native zero-width void placeholders carry no storage. Other overlapping or
    inherited layouts need more evidence and retain the native printer output.
    """
    if datatype.base_structures or datatype.pointer_offset:
        return None
    union = datatype.type.name == "UnionStructureType"
    members = [
        member
        for member in datatype.members
        if not (
            member.type.width == 0 and member.type.type_class.name == "VoidTypeClass"
        )
    ]
    if any(
        member.bit_width
        or not member.name
        or not re.fullmatch(r"[A-Za-z_]\w*", member.name)
        for member in members
    ):
        return None
    if len({member.name for member in members}) != len(members):
        return None
    fields, offset = [], 0
    names = {member.name for member in members}

    def padding(start: int, size: int) -> str:
        label = f"__bn_padding_{start:x}"
        while label in names:
            label += "_"
        names.add(label)
        return f"    unsigned char {label}[{size}]; /* Native storage gap. */"

    for member in members:
        if member.offset < (0 if union else offset) or (union and member.offset != 0):
            return None
        if not union and member.offset > offset:
            fields.append(padding(offset, member.offset - offset))
        if member.type.type_class.name == "StructureTypeClass":
            nested = structure_declaration(member.type, "")
            if nested is None:
                return None
            fields.append(nested.rstrip(";") + " " + member.name + ";")
        else:
            fields.append("    " + declaration(member.type, member.name) + ";")
        offset = max(offset, member.offset + member.type.width)
    if offset > datatype.width or datatype.alignment < 1:
        return None
    if datatype.width > offset:
        fields.append(
            padding(
                0 if union else offset,
                datatype.width if union else datatype.width - offset,
            )
        )
    kind = "union" if union else "struct"
    return (
        f"{kind} __attribute__((packed, aligned({datatype.alignment}))) {name}\n{{\n"
        + "\n".join(fields)
        + "\n};"
    )


def native_types(view) -> tuple:
    from binaryninja import StructureType, TypePrinter, TokenEscapingType

    printer = TypePrinter.default
    definitions, layouts = (
        [
            "#if defined(__SIZEOF_INT128__)",
            "typedef __int128 int128_t;",
            "typedef unsigned __int128 uint128_t;",
            "#endif",
        ],
        {},
    )
    for qualified, datatype in sorted(
        view.types.items(), key=lambda item: str(item[0])
    ):
        name = str(qualified)
        lines = printer.get_type_lines(
            datatype,
            view.type_container,
            qualified,
            escaping=TokenEscapingType.NoTokenEscapingType,
        )
        rendered = "\n".join(
            "".join(token.text for token in line.tokens) for line in lines
        )
        if isinstance(datatype, StructureType):
            rendered = structure_declaration(datatype, name) or rendered
        if rendered.strip():
            definitions.append(rendered)
        if isinstance(datatype, StructureType):
            layouts[name] = {
                "name": name,
                "size": datatype.width,
                "alignment": datatype.alignment,
                "fields": [
                    {
                        "name": member.name,
                        "offset": member.offset,
                        "size": member.type.width,
                        "type": str(member.type),
                    }
                    for member in datatype.members
                    if not (
                        member.type.width == 0
                        and member.type.type_class.name == "VoidTypeClass"
                    )
                ],
                "zero_width_placeholders": [
                    {"name": member.name, "offset": member.offset}
                    for member in datatype.members
                    if member.type.width == 0
                    and member.type.type_class.name == "VoidTypeClass"
                ],
                "origin": "binaryninja_type_recovery",
                "certainty": "inferred",
            }
    return definitions, layouts


def metadata(view) -> Dict:
    from binaryninja import SymbolType

    functions, used = [], set()
    natives = sorted(
        view.functions, key=lambda function: (function.start, function.arch.name)
    )
    addresses = set()
    for function in natives:
        # The shared protocol keys functions by address. Do not merge polyglot
        # functions which need an architecture discriminator.
        if function.start in addresses:
            raise ValueError(
                f"Multiple native functions at {hex(function.start)} are not representable"
            )
        addresses.add(function.start)
        original = function.name
        base = (
            f"fcn.{function.start:08x}"
            if re.fullmatch(r"sub_[0-9a-fA-F]+", original)
            else original
        )
        name = base if base not in used else f"{base}__at_{function.start:x}"
        used.add(name)
        ranges = [
            {"start": hex(span.start), "end": hex(span.end)}
            for span in function.address_ranges
        ]
        imported = function.symbol.type == SymbolType.ImportedFunctionSymbol
        convention = function.calling_convention
        functions.append(
            {
                "name": name,
                "original_name": original,
                "aliases": sorted(
                    {function.symbol.raw_name, function.symbol.full_name, original}
                ),
                "address": hex(function.start),
                "offset": function.start,
                "size": sum(
                    int(span["end"], 16) - int(span["start"], 16) for span in ranges
                ),
                "ranges": ranges,
                "is_import": imported,
                "is_thunk": imported,
                "thunk_target": {
                    "name": original,
                    "address": hex(function.start),
                    "external": True,
                }
                if imported
                else None,
                "signature": declaration(function.type, original),
                "provenance": {
                    "symbol_source": function.symbol.type.name,
                    "signature_source": "binaryninja_inferred",
                    "signature_confidence": function.type.confidence,
                    "calling_convention": convention.name if convention else None,
                    "analysis_skipped": function.analysis_skipped,
                },
            }
        )
    by_address = {function["offset"]: function["name"] for function in functions}
    calls = {
        by_address[function.start]: sorted(
            {
                by_address[address]
                for address in function.callee_addresses
                if address in by_address
            }
        )
        for function in natives
    }
    imports, exports = [], []
    import_types = (
        SymbolType.ImportedFunctionSymbol,
        SymbolType.ImportAddressSymbol,
        SymbolType.ExternalSymbol,
    )
    for symbol in view.get_symbols():
        if symbol.type in import_types:
            function = view.get_function_at(symbol.address)
            variable = view.get_data_var_at(symbol.address)
            signature = ""
            if function:
                signature = declaration(function.type, symbol.full_name)
            elif (
                variable
                and variable.type.type_class.name == "PointerTypeClass"
                and variable.type.target.type_class.name == "FunctionTypeClass"
            ):
                signature = declaration(variable.type.target, symbol.full_name)
            imports.append(
                {
                    "name": symbol.full_name,
                    "address": hex(symbol.address),
                    "signature": signature,
                    "signature_source": "binaryninja_inferred",
                }
            )
        elif symbol.binding.name in ("GlobalBinding", "WeakBinding"):
            exports.append({"name": symbol.full_name, "vaddr": symbol.address})
    sections = []
    for name, section in view.sections.items():
        segment = view.get_segment_at(section.start)
        if segment is None:
            continue
        sections.append(
            {
                "name": name,
                "vaddr": section.start,
                "size": section.length,
                "vsize": section.length,
                "initialized": section.start < segment.start + segment.data_length,
                "read": segment.readable,
                "write": segment.writable,
                "execute": segment.executable,
            }
        )
    objects = []
    for address, variable in view.data_vars.items():
        segment = view.get_segment_at(address)
        symbol = view.get_symbol_at(address)
        if segment and not segment.executable and variable.type.width > 0:
            objects.append(
                {
                    "name": symbol.full_name if symbol else f"data_{address:x}",
                    "vaddr": address,
                    "size": variable.type.width,
                    "type": str(variable.type),
                }
            )
    strings = []
    for item in view.strings:
        encoding = {
            "AsciiString": "utf-8",
            "Utf8String": "utf-8",
            "Utf16String": "utf-16-le",
            "Utf32String": "utf-32-le",
        }.get(item.type.name)
        if encoding is None:
            continue
        if view.endianness.name == "BigEndian":
            encoding = encoding.replace("-le", "-be")
        raw = view.read(item.start, item.length)
        try:
            value = raw.decode(encoding).rstrip("\0")
        except UnicodeError:
            continue
        symbol = view.get_symbol_at(item.start)
        strings.append(
            {
                "name": symbol.full_name if symbol else f"data_{item.start:x}",
                "string": value,
                "vaddr": item.start,
                "length": item.length,
            }
        )
    definitions, layouts = native_types(view)
    return {
        "binary_info": binary_info(view),
        "functions": functions,
        "imports": imports,
        "exports": exports,
        "sections": sections,
        "data_symbols": objects,
        "strings": strings,
        "str_map": {},
        "call_graph": calls,
        "types": definitions,
        "layouts": layouts,
    }


def operand(instruction) -> Dict:
    result = {"kind": instruction.operation.name, "size": instruction.size}
    if instruction.operation.name in (
        "HLIL_CONST",
        "HLIL_CONST_PTR",
        "HLIL_IMPORT",
        "MLIL_CONST",
        "MLIL_CONST_PTR",
        "MLIL_IMPORT",
    ):
        result.update(kind="constant", offset=instruction.constant)
    return result


def render_lines(lines) -> tuple:
    """Keep the complete C and native identity/value tokens with exact offsets.

    Display punctuation and whitespace carry no binding identity. Keeping a
    record for every indentation token multiplies cache size on large inputs;
    their text remains in the immutable source, including unknown operations.
    """
    display_tokens = {
        "IndentationToken",
        "BraceToken",
        "AddressSeparatorToken",
        "TextToken",
        "OperationToken",
        "KeywordToken",
        "OperandSeparatorToken",
    }
    source, tokens = [], []
    offset = 0
    for line in lines:
        for token in line.tokens:
            text = token.text
            if token.type.name not in display_tokens:
                tokens.append(
                    {
                        "text": text,
                        "start": offset,
                        "end": offset + len(text),
                        "type": token.type.name,
                        "value": token.value,
                        "site": hex(line.address),
                        "expr_index": token.il_expr_index
                        if token.il_expr_index != 0xFFFFFFFFFFFFFFFF
                        else None,
                    }
                )
            source.append(text)
            offset += len(text)
        source.append("\n")
        offset += 1
    return "".join(source), tokens


def signed_comparison_constant(instruction) -> Optional[Dict]:
    """Recover a literal's signed width when HLIL and MLIL agree.

    Pseudo C sometimes displays a negative 32-bit comparator as 0xfffffff9,
    which C interprets as unsigned. Restrict lowering to a signed integer
    variable compared with a constant, with matching widths in both ILs.
    """
    operators = {
        "HLIL_CMP_SLT": "<",
        "HLIL_CMP_SLE": "<=",
        "HLIL_CMP_SGT": ">",
        "HLIL_CMP_SGE": ">=",
    }
    operation = instruction.operation.name
    if (
        operation not in operators
        or instruction.left.operation.name != "HLIL_VAR"
        or instruction.right.operation.name != "HLIL_CONST"
    ):
        return None
    datatype = instruction.left.expr_type
    size = instruction.right.size
    if (
        datatype is None
        or datatype.type_class.name != "IntegerTypeClass"
        or not datatype.signed
        or datatype.width != size
        or size not in (1, 2, 4, 8)
    ):
        return None
    value = instruction.right.constant
    if not (1 << (size * 8 - 1)) <= value < (1 << (size * 8)):
        return None
    middle = instruction.mlil
    if (
        middle is None
        or middle.operation.name != operation.replace("HLIL_", "MLIL_")
        or middle.left.size != size
        or middle.right.size != size
        or middle.right.operation.name != "MLIL_CONST"
    ):
        return None
    if (middle.right.constant & ((1 << (size * 8)) - 1)) != value:
        return None
    return {
        "site": hex(instruction.address),
        "literal_expr_index": instruction.right.expr_index,
        "variable": instruction.left.var.name,
        "operator": operators[operation],
        "bits": size * 8,
        "value": value,
        "origin": "binaryninja_hlil_mlil_comparison",
        "certainty": "inferred",
    }


def decompile(view, address: int, normalized: bool = False) -> Dict:
    from binaryninja import DisassemblySettings, DisassemblyOption

    function = view.get_function_at(address)
    if function is None:
        raise ValueError(f"No function at {hex(address)}")
    if function.analysis_skipped:
        raise ValueError(f"Native analysis skipped {hex(address)}")
    representation = function.pseudo_c
    if representation is None:
        raise ValueError(f"Pseudo C is unavailable at {hex(address)}")
    settings = DisassemblySettings()
    settings.set_option(DisassemblyOption.ShowAddress, False)
    settings.set_option(DisassemblyOption.ShowOpcode, False)
    settings.set_option(DisassemblyOption.ShowCollapseIndicators, False)
    settings.set_option(DisassemblyOption.ShowTypeCasts, True)
    # Retain the language representation's lines without GUI word wrapping.
    settings.set_option(DisassemblyOption.DisableLineFormatting, True)
    lines = representation.get_linear_lines(representation.hlil.root, settings)
    code, tokens = render_lines(lines)
    signature = declaration(function.type, function.name)
    if "{" not in code:
        raise ValueError("Pseudo C did not produce a structured function body")
    if "(" not in code[: code.index("{")]:
        prefix = signature + "\n"
        code = prefix + code
        for token in tokens:
            token["start"] += len(prefix)
            token["end"] += len(prefix)
    packet = {
        "schema_version": 1,
        "origin": "binaryninja",
        "address": hex(address),
        "mode": "normalized" if normalized else "basic",
        "source_sha256": hashlib.sha256(code.encode()).hexdigest(),
        "calls": [],
        "references": [],
        "operations": [],
        "types": [],
        "memory_accesses": [],
        "returns": [],
        "gaps": [],
        "source_calls": [],
        "source_globals": [],
        "source_signed_constants": [],
        "tokens": tokens,
    }
    native_sites = {}
    for site in function.call_sites:
        targets = list(view.get_callees(site.address, function, site.arch))
        low = function.get_low_level_il_at(site.address)
        literal_target = None
        if low is not None and low.operation.name in (
            "LLIL_CALL",
            "LLIL_TAILCALL",
            "LLIL_JUMP",
        ):
            if low.dest.operation.name in ("LLIL_CONST_PTR", "LLIL_CONST"):
                literal_target = low.dest.constant
        for target in targets or [None]:
            symbol = view.get_symbol_at(target) if target is not None else None
            call = {
                "site": hex(site.address),
                "target": hex(target) if target is not None else None,
                "name": symbol.full_name if symbol else None,
                "kind": "direct" if len(targets) == 1 else "indirect",
                "origin": "binaryninja_native_reference",
                "certainty": "inferred",
                "instruction_target": hex(literal_target)
                if literal_target is not None
                else None,
            }
            native_sites.setdefault(site.address, []).append(call)
            packet["calls"].append(call)
    signed_constants = []
    for instruction in representation.hlil.traverse(lambda instruction: instruction):
        operation = instruction.operation.name
        site = hex(instruction.address)
        signed = signed_comparison_constant(instruction)
        if signed is not None:
            signed_constants.append(signed)
        if operation in ("HLIL_CALL", "HLIL_TAILCALL"):
            destination = instruction.dest
            target = (
                destination.constant
                if destination.operation.name in ("HLIL_CONST_PTR", "HLIL_IMPORT")
                else None
            )
            for call in native_sites.get(instruction.address, []):
                call["high_il_present"] = True
                call["arguments"] = [
                    operand(argument) for argument in instruction.params
                ]
                if target is not None and call["target"] == call[
                    "instruction_target"
                ] == hex(target):
                    call["certainty"] = "confirmed"
            if not native_sites.get(instruction.address):
                packet["gaps"].append(
                    {
                        "kind": "unresolved_call",
                        "site": site,
                        "reason": "HLIL call lacks a native target reference",
                    }
                )
        elif operation in ("HLIL_DEREF", "HLIL_DEREF_FIELD"):
            packet["memory_accesses"].append(
                {
                    "site": site,
                    "size": instruction.size,
                    "origin": "binaryninja_hlil",
                    "certainty": "inferred",
                }
            )
        elif operation == "HLIL_RET":
            packet["returns"].append(
                {
                    "site": site,
                    "values": [operand(value) for value in instruction.src],
                    "origin": "binaryninja_hlil",
                    "certainty": "inferred",
                }
            )
        if normalized and len(packet["operations"]) < 20000:
            packet["operations"].append(
                {
                    "site": site,
                    "opcode": operation,
                    "size": instruction.size,
                    "origin": "binaryninja_hlil",
                    "certainty": "inferred",
                }
            )
    if normalized and function.mlil is not None:
        for instruction in function.mlil.instructions:
            if len(packet["operations"]) >= 20000:
                break
            packet["operations"].append(
                {
                    "site": hex(instruction.address),
                    "opcode": instruction.operation.name,
                    "size": instruction.size,
                    "origin": "binaryninja_mlil",
                    "certainty": "inferred",
                }
            )
    if normalized and len(packet["operations"]) == 20000:
        packet["gaps"].append({"kind": "limit", "reason": "HLIL operation limit"})
    signed_spans = set()
    for constant in signed_constants:
        matches = [
            token
            for token in tokens
            if token["type"] == "IntegerToken"
            # A rendered statement's address can differ from the flag producer.
            # The literal's native expression identity binds the precise token.
            and token["expr_index"] == constant["literal_expr_index"]
            and token["value"] == constant["value"]
            and re.search(
                r"(?<![\w.])"
                + re.escape(constant["variable"])
                + r"\s*"
                + re.escape(constant["operator"])
                + r"\s*$",
                code[: token["start"]],
            )
        ]
        if len(matches) == 1 and matches[0]["start"] not in signed_spans:
            token = matches[0]
            signed_spans.add(token["start"])
            packet["source_signed_constants"].append(
                {
                    **constant,
                    "source": token["text"],
                    "spans": [[token["start"], token["end"]]],
                }
            )
        else:
            packet["gaps"].append(
                {
                    "kind": "signed_comparison",
                    "site": constant["site"],
                    "reason": "Signed IL literal lacks an unambiguous source-token binding",
                }
            )
    globals_ = {}
    for token in tokens:
        if token["type"] == "CodeSymbolToken":
            candidates = [
                call
                for call in packet["calls"]
                if call["target"] == hex(token["value"])
                and call["site"] == token["site"]
                and call["certainty"] == "confirmed"
            ]
            if len(candidates) == 1 and re.match(r"\s*\(", code[token["end"] :]):
                call = candidates[0]
                call["source_token"] = True
                packet["source_calls"].append(
                    {
                        "source": token["text"],
                        "spans": [[token["start"], token["end"]]],
                        "site": token["site"],
                        "target": call["target"],
                        "origin": "binaryninja_call_token",
                        "certainty": "confirmed",
                    }
                )
        if token["type"] != "DataSymbolToken":
            continue
        native_address = token["value"]
        packet["references"].append(
            {
                "site": token["site"],
                "address": hex(native_address),
                "name": token["text"],
                "origin": "binaryninja_data_token",
            }
        )
        variable = view.get_data_var_at(native_address)
        segment = view.get_segment_at(native_address)
        if (
            variable is None
            or variable.type.width < 1
            or segment is None
            or segment.executable
        ):
            continue
        if token["text"] in ("stdin", "stdout", "stderr", "environ"):
            continue
        shape = declaration(variable.type, "native_storage")
        suffix = hashlib.sha256(shape.encode()).hexdigest()[:12]
        alias = f"bn_global_at_{native_address:x}_{suffix}"
        type_alias = "bn_storage_type_" + suffix
        key = (token["text"], native_address)
        if key not in globals_:
            globals_[key] = {
                "source": token["text"],
                "alias": alias,
                "type_alias": type_alias,
                "declaration": "typedef "
                + declaration(variable.type, type_alias)
                + ";",
                "address": hex(native_address),
                "size": variable.type.width,
                "readonly": not segment.writable,
                "origin": "binaryninja_typed_global_token",
                "certainty": "inferred",
                "spans": [],
            }
        globals_[key]["spans"].append([token["start"], token["end"]])
    packet["source_globals"] = list(globals_.values())
    return {"code": code, "signature": signature, "evidence": packet}
