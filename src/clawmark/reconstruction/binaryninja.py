"""Conservative C spelling changes for Binary Ninja's Pseudo C annotations."""

import re
from typing import Dict

from clawmark.reconstruction.writer import _transform_c_syntax, sanitize_c_identifier


def local_token_bindings(evidence: Dict) -> Dict:
    """Normalize only locals identified by native tokens and variable identities.

    Binary Ninja can display SSA condition names such as ``cond:2_1``. Replacing
    arbitrary text would also change labels, strings, or unrelated symbols.
    These bindings join the other digest-checked edits before any offsets move.
    """
    tokens = evidence.get("tokens", [])
    used = {
        token["text"]
        for token in tokens
        if re.fullmatch(r"[A-Za-z_]\w*", token["text"])
    }
    bindings = {}
    for token in tokens:
        if token["type"] != "LocalVariableToken":
            continue
        name = token["text"]
        alias = sanitize_c_identifier(name)
        if alias == name:
            continue
        key = (token["value"], name)
        if key not in bindings:
            candidate, suffix = alias, 0
            while candidate in used:
                suffix += 1
                candidate = f"{alias}_{suffix}"
            used.add(candidate)
            bindings[key] = {
                "source": name,
                "alias": candidate,
                "native_variable": token["value"],
                "origin": "binaryninja_local_token",
                "spans": [],
            }
        bindings[key]["spans"].append([token["start"], token["end"]])
    return {**evidence, "source_locals": list(bindings.values())}


def string_token_bindings(code: str, evidence: Dict) -> Dict:
    """Escape content quotes identified by StringToken, never C delimiters.

    Pseudo C can leave quotation marks unescaped inside string content. The
    native tokens distinguish those characters from the enclosing delimiters;
    raw backslashes and already escaped quotation marks remain unchanged.
    """
    spans = []
    for token in evidence.get("tokens", []):
        if token["type"] != "StringToken":
            continue
        for index, character in enumerate(token["text"]):
            if character != '"':
                continue
            start = token["start"] + index
            cursor = start
            while cursor > 0 and code[cursor - 1] == "\\":
                cursor -= 1
            if (start - cursor) % 2 == 0:
                spans.append([start, start + 1])
    return {
        **evidence,
        "source_string_quotes": [
            {"source": '"', "spans": spans, "origin": "binaryninja_string_token"}
        ]
        if spans
        else [],
    }


def normalize_annotations(code: str) -> str:
    """Retain inferred function attributes as comments, without asserting them.

    These display keywords are not C identifiers or executable operations.
    Keeping them after the declarator prevents the C parser from seeing a body.
    Strings, comments, and uses outside a declaration suffix remain untouched.
    """

    def normalize(syntax: str) -> str:
        syntax = re.sub(r"\bnullptr\b", "NULL", syntax)
        # Pseudo C spells an aggregate value as `= struct Name { ... }`.
        # The C compound-literal spelling keeps its type and initializer intact.
        syntax = re.sub(
            r"(=\s*)((?:struct|union)\s+[A-Za-z_]\w*)\s*(?=\{)",
            r"\1(\2)",
            syntax,
        )
        syntax = re.sub(
            r"\s+@\s*(-?0x[0-9a-fA-F]+|[A-Za-z_]\w*)(?=\s*(?:,|\)))",
            lambda match: " /* Native parameter storage: " + match[1] + " */",
            syntax,
        )
        return re.sub(
            r"(?<=\))\s+((?:__(?:pure|noreturn)\s*)+)(?=[{;]|$)",
            lambda match: " /* Native inference: " + match[1].strip() + " */ ",
            syntax,
        )

    return _transform_c_syntax(code, normalize)
