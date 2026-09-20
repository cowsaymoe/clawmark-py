"""Lossless spelling changes for native types that are not legal C syntax."""

import hashlib
import re
from typing import Dict, List, Tuple

from clawmark.reconstruction.symbols import native_tag_names


def prepare_type_declarations(
    definitions: List[str], layouts: Dict
) -> Tuple[List[str], Dict[str, str]]:
    """Preserve native annotations and give C++ type spellings stable C names.

    Empty Ghidra class placeholders get storage of their recorded extent. No
    fields or class relationships are inferred from a demangled name.
    """
    from clawmark.reconstruction.writer import (
        _masked_c_syntax,
        _transform_c_syntax,
        _typedef_aliases,
        sanitize_c_identifier,
    )

    definitions = list(definitions)
    by_name: Dict[str, List[Dict]] = {}
    for layout in layouts.values():
        by_name.setdefault(layout["name"], []).append(layout)
    tags = dict(
        (name, kind)
        for definition in definitions
        for kind, name in native_tag_names(_masked_c_syntax(definition))
    )
    # DataTypeWriter can omit a C++ class when a dynamic built-in has the same
    # short name (notably /string versus /Demangler/std/__cxx11/string).
    for name, candidates in by_name.items():
        if (
            name not in tags
            and len(candidates) == 1
            and not candidates[0].get("fields")
            and candidates[0].get("size", 0) > 0
        ):
            definitions.append(f"struct {name} {{ /* Native opaque type. */ }};")
            tags[name] = "struct"

    result = []
    for definition in definitions:
        definition = _transform_c_syntax(
            definition,
            lambda syntax: re.sub(
                r"\s+(__\s*\(\(offset\([^()]*\)\)\))",
                r" /* Ghidra pointer annotation: \1 */",
                syntax,
            ),
        )
        syntax = _masked_c_syntax(definition)
        empty = re.search(r"\{\s*\}", syntax)
        tag = next(iter(native_tag_names(syntax)), None)
        candidates = by_name.get(tag[1], []) if tag else []
        if empty and len(candidates) == 1:
            layout = candidates[0]
            size = layout.get("size", 0)
            if not layout.get("fields") and size > 0:
                position = empty.start() + 1
                definition = (
                    definition[:position]
                    + f"\n    unsigned char __ghidra_storage[{size}];"
                    + " /* Native extent; internal layout unknown. */\n"
                    + definition[position:]
                )
        result.append(definition)

    aliases = set().union(*(_typedef_aliases(item) for item in result))
    # Ghidra's C++ output uses class names without 'struct', even when its type
    # writer exports only the tag. Make those implicit aliases explicit in C.
    for name, kind in sorted(tags.items()):
        if name not in aliases:
            result.append(f"typedef {kind} {name} {name};")
            aliases.add(name)
    names = aliases | set(tags)
    mapping = {}
    used = set(names)
    for name in sorted(names):
        if re.fullmatch(r"[A-Za-z_]\w*", name):
            continue
        suffix = hashlib.sha256(name.encode()).hexdigest()[:12]
        base = sanitize_c_identifier(f"ghidra_{name}")
        replacement = f"{base}_{suffix}"
        while replacement in used:
            replacement += "_type"
        mapping[name] = replacement
        used.add(replacement)
    return result, mapping


def apply_native_type_tokens(code: str, evidence: Dict) -> str:
    """Replace only type tokens located by Ghidra in the original cached C.

    Names such as 'string' and 'cb' can denote several different native types.
    Source spans retain that distinction without renaming variables, calls,
    comments, or another type with the same short name.
    """
    records = evidence.get("source_types", [])
    if not records:
        return code
    if hashlib.sha256(code.encode()).hexdigest() != evidence.get("source_sha256"):
        raise ValueError("Native type token evidence does not match the cached source")
    edits = []
    for record in records:
        alias = record["alias"]
        if not re.fullmatch(r"[A-Za-z_]\w*", alias):
            raise ValueError("Invalid native type alias")
        for start, end in record["spans"]:
            if not 0 <= start < end <= len(code) or code[start:end] != record["source"]:
                raise ValueError(
                    "Native type token span does not match the cached source"
                )
            edits.append((start, end, alias))
    pieces, cursor = [], 0
    for start, end, alias in sorted(edits):
        if start < cursor:
            raise ValueError("Overlapping native type token spans")
        pieces.extend((code[cursor:start], alias))
        cursor = end
    pieces.append(code[cursor:])
    return "".join(pieces)
