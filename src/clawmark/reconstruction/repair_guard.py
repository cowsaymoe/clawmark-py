"""Conservative checks on syntax repairs, not a proof of C equivalence."""

import re
from difflib import SequenceMatcher
from typing import Dict, List, Optional


def apply_anchored_edits(source: str, edits: List[Dict]) -> Optional[str]:
    if not edits or len(edits) > 32:
        return None
    spans = []
    for edit in edits:
        if not isinstance(edit, dict) or set(edit) != {"old", "new"}:
            return None
        old, new = edit["old"], edit["new"]
        if not isinstance(old, str) or not old or not isinstance(new, str):
            return None
        if source.count(old) != 1:
            return None
        start = source.index(old)
        spans.append((start, start + len(old), new))
    spans.sort()
    if any(left[1] > right[0] for left, right in zip(spans, spans[1:])):
        return None
    candidate = source
    for start, end, new in reversed(spans):
        candidate = candidate[:start] + new + candidate[end:]
    return candidate if candidate != source else None


def preserves_operations(original: str, candidate: str, header: bool = False) -> bool:
    from clawmark.llm.analyzer import AIAnalyzer

    if AIAnalyzer._contains_scanner_exclusion_marker(candidate):
        return False
    before = AIAnalyzer._mask_c_comments_and_literals(original)
    after = AIAnalyzer._mask_c_comments_and_literals(candidate)
    if before is None or after is None:
        return False

    def directives(text: str):
        return re.findall(r"^\s*#.*$", text, re.MULTILINE)

    if directives(before) != directives(after):
        return False
    # A header repair can add declarations, but cannot alter existing ones or
    # introduce executable definitions. The writer owns all function prototypes.
    if header:
        if AIAnalyzer._function_definitions(candidate):
            return False
        old_lines, new_lines = original.splitlines(), candidate.splitlines()
        for operation, _, _, first, last in SequenceMatcher(
            None, old_lines, new_lines, autojunk=False
        ).get_opcodes():
            if operation == "equal":
                continue
            added = "\n".join(new_lines[first:last]).strip()
            if operation != "insert" or (
                added and not AIAnalyzer._is_single_type_definition(added)
            ):
                return False
        return True
    old_defs = AIAnalyzer._function_definitions(original)
    new_defs = AIAnalyzer._function_definitions(candidate)
    if not old_defs or not new_defs or len(old_defs) != 1 or len(new_defs) != 1:
        return False
    if old_defs[0][0] != new_defs[0][0]:
        return False
    # Changing a signature changes callers too; declaration repairs must occur
    # centrally rather than in an isolated body proposal.
    if re.sub(r"\s+", "", before[: old_defs[0][1]]) != re.sub(
        r"\s+", "", after[: new_defs[0][1]]
    ):
        return False
    # Preserve every operand, operator, identifier, delimiter, and their order.
    # In particular, checking just call names missed changed call arguments,
    # pointer bases, and array indexes. Body repairs may insert terminators;
    # recovered declarations belong in the shared headers.
    token_pattern = r"[A-Za-z_]\w*|0[xX][\da-fA-F]+|\d+(?:\.\d+)?|>>=|<<=|->|\+\+|--|==|!=|<=|>=|&&|\|\||[^\s]"
    old_body, new_body = before[old_defs[0][1] :], after[new_defs[0][1] :]
    old_tokens = re.findall(token_pattern, old_body)
    new_tokens = re.findall(token_pattern, new_body)
    if [t for t in old_tokens if t != ";"] != [t for t in new_tokens if t != ";"]:
        return False
    # Do not remove an existing statement boundary or insert an empty control
    # body (if/while/for/switch). Such changes can compile while changing flow.
    index = 0
    for token in new_tokens:
        if index < len(old_tokens) and token == old_tokens[index]:
            index += 1
        elif token == ";":
            preceding = old_tokens[:index]
            if not preceding or preceding[-1] in ("{", ";", ":"):
                return False
            if preceding[-1] == ")":
                depth = 1
                opener = len(preceding) - 2
                while opener >= 0 and depth:
                    depth += (preceding[opener] == ")") - (preceding[opener] == "(")
                    opener -= 1
                if depth or (
                    opener >= 0
                    and preceding[opener] in ("if", "while", "for", "switch")
                ):
                    return False
        else:
            return False
    if index != len(old_tokens):
        return False
    literals = r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\''
    return re.findall(literals, original) == re.findall(literals, candidate)
