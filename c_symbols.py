"""Bounded lexical symbol replacement before imperfect C can be parsed."""

import re
from typing import Callable, Iterable, Set


class ReferenceMatcher:
    """Match ordinary tokens once and unusual native aliases with a prefix trie.

    Unlike a regex alternative per alias, matching work does not grow with the
    total symbol count. The callback receives an ordinary re.Match object.
    """

    def __init__(self, aliases: Iterable[str]):
        self.trie = {}
        first = set()
        for alias in aliases:
            if not alias or re.fullmatch(r"[\w.]+", alias):
                continue
            first.add(alias[0])
            node = self.trie
            for character in alias:
                node = node.setdefault(character, {})
            node[None] = True
        extras = re.escape("".join(sorted(first)))
        self.starts = re.compile(r"(?<![\w.])(?=[\w." + extras + r"])")
        self.word = re.compile(r"[\w.]+")

    def sub(self, replace: Callable, source: str) -> str:
        pieces, cursor, search = [], 0, 0
        while start_match := self.starts.search(source, search):
            start = start_match.start()
            node, end, best = self.trie, start, None
            while end < len(source) and source[end] in node:
                node = node[source[end]]
                end += 1
                if None in node and (
                    end == len(source)
                    or not (source[end].isalnum() or source[end] in "_.")
                ):
                    best = end
            match = self.word.match(source, start)
            if best is not None:
                # A bounded slice pattern gives callbacks the original offsets.
                match = re.compile(r"[\s\S]{" + str(best - start) + "}").match(
                    source, start
                )
            if match is None:
                search = start + 1
                continue
            pieces.extend((source[cursor:start], replace(match)))
            cursor = search = match.end()
        pieces.append(source[cursor:])
        return "".join(pieces)


def local_identifiers(code: str) -> Set[str]:
    """Conservatively protect parameter/local bindings during lexical renaming.

    A false positive leaves a reference unresolved instead of redirecting it.
    AST-based checks later report references which cannot be established.
    """
    body = code.find("{")
    if body < 0:
        return set()
    declaration = re.compile(
        r"(?:\b(?:const|volatile|unsigned|signed|struct|union|enum)\s+)*"
        r"\b[A-Za-z_]\w*\s+(?:\*\s*)*([A-Za-z_]\w*)\s*(?=[,;=\[)])"
    )
    names = {
        match.group(1)
        for match in declaration.finditer(code)
        if not re.match(r"(?:return|goto|case)\b", match.group(0))
    }
    names.update(
        re.findall(r"\(\s*\*\s*([A-Za-z_]\w*)(?:\s*\[[^]]*\])*\s*\)\s*[([]", code)
    )
    for match in declaration.finditer(code, body + 1):
        if re.match(r"(?:return|goto|case)\b", match.group(0)):
            continue
        depth = 0
        for offset in range(match.end(), len(code)):
            character = code[offset]
            if character in "([{":
                depth += 1
            elif character in ")]}":
                depth -= 1
            if depth < 0 or (depth == 0 and character == ";"):
                break
            if depth == 0 and character == ",":
                following = re.match(
                    r"\s*\**\s*([A-Za-z_]\w*)\s*(?=[,;=\[])", code[offset + 1 :]
                )
                if following:
                    names.add(following[1])
    return names
