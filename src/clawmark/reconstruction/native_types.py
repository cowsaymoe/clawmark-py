"""Lossless spelling changes for native types that are not legal C syntax."""

import hashlib
import re
from typing import Dict, Iterable, List, Tuple

from clawmark.reconstruction.symbols import (
    ReferenceMatcher,
    native_name_before,
    native_tag_names,
)


_IMAGE_RELATIVE_SUFFIX = re.compile(r"\s*\*(32|64)\s+__\s*\(\(image-base-relative\)\)")

# Ghidra keeps a second definition of an already used type name under a
# ``.conflict`` suffix (``.conflict1``, ``.conflict2``, ... for further copies).
# DataTypeWriter exports that dotted name verbatim, while the decompiler prints
# it as a C identifier with the dot replaced by an underscore.
_GHIDRA_CONFLICT_NAME = re.compile(r"([A-Za-z_]\w*)\.(conflict\d*)")


def decompiler_type_spelling(name: str) -> str:
    """Return how Ghidra's decompiler spells ``name`` in its C output.

    Only conflict suffixes are rewritten this way; every other spelling is
    returned unchanged, so a non-identifier result still needs an alias.
    """
    return _GHIDRA_CONFLICT_NAME.sub(r"\1_\2", name)


def _image_relative_spans(syntax: str) -> Iterable[Tuple[int, int, int]]:
    """Consume complete native pointer names, including nested relative types."""
    previous = None
    for match in _IMAGE_RELATIVE_SUFFIX.finditer(syntax):
        if previous is not None and not syntax[previous[1] : match.start()].strip():
            start = previous[0]
        else:
            name = native_name_before(syntax[: match.start()])
            if name is None:
                previous = None
                continue
            start = name[0]
        previous = start, match.end(), int(match[1])
        yield previous


def _image_relative_declarations(
    definitions: List[str], layouts: Dict
) -> Tuple[List[str], Dict[str, str]]:
    """Lower image-relative values without giving them absolute-pointer semantics.

    DataTypeWriter puts the entire annotated type name in the alias position.
    Its ordinary typedef parser can discard an inner alias, so also collect
    complete type identities from the native field records.
    """
    from clawmark.reconstruction.writer import (
        _masked_c_syntax,
        _transform_c_syntax,
        sanitize_comment_text,
    )

    syntax = [_masked_c_syntax(item) for item in definitions]
    spellings = {
        text[start:end]: bits
        for text in syntax
        for start, end, bits in _image_relative_spans(text)
    }
    conflicting = set()
    for layout in layouts.values():
        for field in layout.get("fields", []):
            name = field.get("type", "").rsplit("/", 1)[-1]
            for start, end, bits in _image_relative_spans(name):
                spelling = name[start:end]
                spellings[spelling] = bits
                if start == 0 and end == len(name) and field["size"] != bits // 8:
                    conflicting.add(spelling)
    for spelling in conflicting:
        spellings.pop(spelling, None)
    used = set(re.findall(r"\b[A-Za-z_]\w*\b", "\n".join(syntax)))
    mapping = {}
    aliases = []
    for spelling, bits in sorted(spellings.items()):
        digest = hashlib.sha256(spelling.encode()).hexdigest()[:12]
        alias = f"ghidra_image_relative_{bits}_{digest}"
        while alias in used:
            alias += "_type"
        used.add(alias)
        mapping[spelling] = alias
        aliases.append(
            f"typedef uint{bits}_t {alias};"
            f" /* Native image-relative value: {sanitize_comment_text(spelling)} */"
        )
    if not mapping:
        return definitions, mapping
    matcher = ReferenceMatcher(mapping)
    result = []
    for definition, text in zip(definitions, syntax):
        if text.lstrip().startswith("typedef ") and any(
            text[start:end] in mapping and text[end:].strip() == ";"
            for start, end, _ in _image_relative_spans(text)
        ):
            # These aliases are emitted above with their encoded storage width.
            continue
        result.append(
            _transform_c_syntax(
                definition,
                lambda source: matcher.sub(
                    lambda match: mapping.get(match[0], match[0]), source
                ),
            )
        )
    return [*aliases, *result], mapping


def _array_field_declarations(definition: str, layout: Dict) -> str:
    """Remove dimensions embedded in field names only with matching native types.

    A field named 'reserved[4]' of type 'word[4]' exports as reserved[4][4].
    A field named 'matrix' of type 'word[4][4]' is already correct. Keep native
    names intact and record the C field name for subsequent layout comparisons.
    """
    from clawmark.reconstruction.writer import _masked_c_syntax

    changed = False
    fields = layout.get("fields", [])
    for field in fields:
        named = re.fullmatch(r"([A-Za-z_]\w*)((?:\[\d+\])+)", field["name"])
        if named is None or not field.get("type", "").endswith(named[2]):
            continue
        dimensions = re.search(r"(?:\[\d+\])+$", field["type"])
        if dimensions is None or dimensions[0] != named[2]:
            continue
        if any(
            other is not field and other.get("emitted_name", other["name"]) == named[1]
            for other in fields
        ):
            continue
        syntax = _masked_c_syntax(definition)
        matches = list(
            re.finditer(
                r"\b" + re.escape(field["name"] + named[2]) + r"(?=\s*;)", syntax
            )
        )
        if len(matches) != 1:
            continue
        match = matches[0]
        before = syntax[: match.start()]
        if before.count("{") - before.count("}") != 1:
            continue
        definition = (
            definition[: match.start()]
            + named[1]
            + named[2]
            + definition[match.end() :]
        )
        field["emitted_name"] = named[1]
        changed = True
    if changed and layout.get("alignment") == 1:
        # The corrected DOS record is explicitly byte-aligned in native data.
        # Place the attribute before the body so Clang's complete-layout dump
        # observes it too; a trailing attribute arrives after that early dump.
        tag = re.search(r"\b(?:struct|union)\s+", _masked_c_syntax(definition))
        if tag is not None:
            definition = (
                definition[: tag.end()]
                + "__attribute__((packed)) "
                + definition[tag.end() :]
            )
    return definition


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

    definitions, mapping = _image_relative_declarations(list(definitions), layouts)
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
        if tag and tag[0] in ("struct", "union") and len(candidates) == 1:
            definition = _array_field_declarations(definition, candidates[0])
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
            underlying = ""
            if kind == "enum":
                # A forward declaration of a fixed-width enum must retain its
                # underlying type, including before a by-value record field.
                for definition in definitions:
                    match = re.search(
                        r"\benum\s+" + re.escape(name) + r"\s*:\s*([^{};\n]+)",
                        _masked_c_syntax(definition),
                    )
                    if match:
                        underlying = " : " + match[1].strip()
                        break
            result.append(f"typedef {kind} {name}{underlying} {name};")
            aliases.add(name)
    names = aliases | set(tags)
    used = names | set(mapping.values())
    for name in sorted(names):
        if re.fullmatch(r"[A-Za-z_]\w*", name):
            continue
        # Decompiled bodies and the prototypes extracted from them already use
        # the decompiler's spelling, so the declaration must adopt the same
        # name for them to agree. Another type already holding that spelling
        # is ambiguous: the declaration then gets an alias and the body's
        # spelling stays unresolved rather than being rebound to it.
        spelling = decompiler_type_spelling(name)
        if spelling != name and spelling not in used:
            replacement = spelling
        else:
            suffix = hashlib.sha256(name.encode()).hexdigest()[:12]
            base = sanitize_c_identifier(f"ghidra_{name}")
            replacement = f"{base}_{suffix}"
            while replacement in used:
                replacement += "_type"
        mapping[name] = replacement
        used.add(replacement)
    return result, mapping
