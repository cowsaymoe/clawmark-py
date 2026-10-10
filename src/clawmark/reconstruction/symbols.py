"""Bounded lexical symbol replacement before imperfect C can be parsed."""

from collections import Counter
import hashlib
import re
from typing import Callable, Dict, Iterable, Optional, Set, Tuple


_NATIVE_OPERATOR_NAME = re.compile(
    r"\boperator\s*(?:\(\s*\)|\[\s*\]|(?:new|delete)\s*(?:\[\s*\])?|"
    r"[+\-*/%=&|^!~<>,]+)$"
)
_MSVC_QUOTED_SCOPE = re.compile(r"`[^`'\r\n]*'(?=\s*::)")
# Ghidra may print an RTTI object's MSVC type encoding as a dotted scope,
# including '@' separators, before the actual global token.
_MSVC_DECORATED_SCOPE = re.compile(r"\.[A-Za-z_?$][A-Za-z0-9_?$@]*@[A-Za-z0-9_?$@]*$")


def native_quoted_scope_end(text: str, start: int) -> Optional[int]:
    """Recognize one MSVC local scope atom outside C literals and comments."""
    match = _MSVC_QUOTED_SCOPE.match(text, start)
    return match.end() if match else None


def native_name_before(text: str) -> Optional[Tuple[int, int]]:
    """Locate a complete native name, including balanced templates and scopes.

    Used only in declarations, never to interpret comparison expressions as
    template arguments. The returned span excludes the preceding return type.
    """
    end = len(text.rstrip())
    cursor = end
    start = None
    while cursor:
        start = None
        # Literal operator punctuation (including >> and <=>) is not a
        # template suffix. Specializations such as operator()<int> are.
        operator = _NATIVE_OPERATOR_NAME.search(text[:cursor])
        if operator:
            start = operator.start()
        elif text[cursor - 1] == "'":
            quoted = text.rfind("`", 0, cursor - 1)
            if quoted >= 0 and native_quoted_scope_end(text, quoted) == cursor:
                start = quoted
        elif decorated := _MSVC_DECORATED_SCOPE.search(text[:cursor]):
            start = decorated.start()
        elif text[cursor - 1] == ">":
            component_end = cursor
            depth = 1
            cursor -= 1
            while cursor and depth:
                cursor -= 1
                depth += (text[cursor] == ">") - (text[cursor] == "<")
            if depth:
                return None
            # Ghidra's synthetic lambda namespace is a complete component,
            # not template arguments belonging to the preceding return type.
            # Keep ordinary attached templates such as owner<lambda_1> whole.
            if re.fullmatch(r"<lambda_[\w$]+>", text[cursor:component_end]) and (
                cursor == 0 or not re.match(r"[\w.>]", text[cursor - 1])
            ):
                start = cursor
            else:
                cursor = len(text[:cursor].rstrip())
        if start is None:
            # Ghidra can flatten a lambda's scope separator while leaving its
            # angle brackets intact: <lambda_1>__operator__.
            match = _NATIVE_OPERATOR_NAME.search(text[:cursor]) or re.search(
                r"(?:<lambda_[\w$]+>__)*~?[A-Za-z_][\w.]*$", text[:cursor]
            )
            if match is None:
                return None
            start = match.start()
        cursor = len(text[:start].rstrip())
        if not text[:cursor].endswith("::"):
            break
        separator = cursor - 2
        prefix = text[:separator].rstrip()
        if not prefix or re.search(
            r"(?:\b(?:return|co_return|throw|void|bool|char|short|int|long|float|double)|"
            r"[([{=,;?:&|!+\-*/%])$",
            prefix,
        ):
            # An explicit global scope has no namespace component to its left.
            # Keep the separator without swallowing a return type or keyword.
            start = separator
            break
        cursor = len(prefix)
    return (start, end) if start is not None else None


def native_tag_names(text: str) -> Iterable[Tuple[str, str]]:
    """Yield C/C++ tag spellings without collapsing template specializations."""
    for match in re.finditer(r"\b(struct|union|enum)\s+", text):
        start = match.end()
        # GNU attributes can precede a tag. Do not mistake the annotation for
        # the identity when normalized native records carry explicit packing.
        while attribute := re.match(r"(?:__attribute__|__declspec)\s*\(", text[start:]):
            cursor = start + attribute.end()
            depth = 1
            while cursor < len(text) and depth:
                depth += (text[cursor] == "(") - (text[cursor] == ")")
                cursor += 1
            start = cursor + len(text[cursor:]) - len(text[cursor:].lstrip())
        # An anonymous fixed-width enum starts with ':'; that separator is not
        # a native identity and must never become a global rename for colons.
        if start >= len(text) or not (text[start].isalpha() or text[start] == "_"):
            continue
        end = start
        depth = 0
        while end < len(text):
            char = text[end]
            if char == "<":
                depth += 1
            elif char == ">" and depth:
                depth -= 1
            elif (
                not depth
                and char == ":"
                and not (text[end : end + 2] == "::" or text[end - 1 : end + 1] == "::")
            ):
                break
            elif not depth and not (char.isalnum() or char in "_:.~"):
                break
            end += 1
        if end > start:
            yield match[1], text[start:end]


def native_namespace(namespace: str) -> str:
    """Strip Ghidra's container annotations from a source namespace."""
    namespace = re.sub(r" \(Ghidra(?:Class|Namespace)\)$", "", namespace)
    namespace = namespace.removeprefix("<EXTERNAL>::")
    # A PE import library is Ghidra's container, not a C++ source namespace.
    namespace = re.sub(r"^[^:]+\.(?:dll|exe|sys)::", "", namespace, flags=re.IGNORECASE)
    return "" if namespace in ("Global", "<EXTERNAL>") else namespace


def native_function_aliases(function: dict) -> Set[str]:
    """Include Ghidra's qualified spelling as well as its short symbol name."""
    name = function.get("name", "")
    original = function.get("original_name", name)
    aliases = {name, original, *function.get("aliases", [])} - {""}
    # Ghidra's C printer replaces punctuation in native symbols. Radare2's
    # synthetic sym./fcn. prefixes follow a separate normalization rule.
    printed = (
        re.sub(r"[^A-Za-z0-9_]", "_", original)
        if "namespace" in function.get("provenance", {})
        else original
    )
    if printed:
        aliases.add(printed)
    namespace = native_namespace(function.get("provenance", {}).get("namespace", ""))
    if namespace and original:
        aliases.add(f"{namespace}::{original}")
        aliases.add(f"{namespace}::{printed}")
    return aliases


def prepare_import_symbols(imports: list, functions: list) -> Tuple[list, list]:
    """Give uniquely identified C++ imports their own C names.

    Two namespaces' 'read' methods must not collapse into one extern. An
    Overloaded spellings require native addresses and consistent recovered
    prototypes. Callers resolve them separately using native call edges.
    """
    from clawmark.reconstruction.writer import sanitize_c_identifier

    def key(item: dict) -> Tuple[str, str]:
        library = item.get("library", "")
        namespace = native_namespace(library) if "::" in library else ""
        return namespace, item.get("name", "")

    counts = Counter(key(item) for item in imports)
    prepared, targets = [], {}
    for item in imports:
        namespace, original = identity = key(item)
        if not original or (not namespace and re.fullmatch(r"[A-Za-z_]\w*", original)):
            prepared.append(item)
            continue
        if counts[identity] != 1:
            prepared.append({**item, "unresolved_overload": True})
            targets[identity] = None
            continue
        qualified = f"{namespace}::{original}" if namespace else original
        digest = hashlib.sha256(qualified.encode()).hexdigest()[:12]
        canonical = f"ghidra_import_{sanitize_c_identifier(qualified)}_{digest}"
        prepared.append({**item, "c_name": canonical})
        targets[identity] = canonical

    overloads = _native_import_overloads(
        functions, {identity for identity, name in targets.items() if name is None}
    )
    prepared.extend(overloads.values())
    annotated = []
    for function in functions:
        target = function.get("thunk_target")
        if function.get("is_import") and target and target.get("external"):
            namespace = native_namespace(
                function.get("provenance", {}).get("namespace", "")
            )
            identity = namespace, target["name"]
            if identity in targets:
                overload = overloads.get((*identity, target.get("address")), {})
                canonical = targets[identity] or overload.get("c_name")
                function = {
                    **function,
                    "thunk_target": {
                        **target,
                        "c_name": canonical,
                        "unresolved_overload": canonical is None,
                    },
                }
        annotated.append(function)
    return prepared, annotated


def _native_import_overloads(functions: list, identities: set) -> dict:
    """Keep address-specific thunk prototypes only when all records agree."""
    from clawmark.reconstruction.writer import sanitize_c_identifier

    candidates = {}
    for function in functions:
        target = function.get("thunk_target") or {}
        if not function.get("is_import") or not target.get("external"):
            continue
        provenance = function.get("provenance", {})
        namespace = native_namespace(provenance.get("namespace", ""))
        identity = namespace, target["name"]
        if identity not in identities or not target.get("address"):
            continue
        original = function.get("original_name", function["name"])
        signature = function.get("signature", "")
        if not signature or provenance.get("signature_source", "DEFAULT") == "DEFAULT":
            continue
        pattern = re.compile(r"(?<![\w.])" + re.escape(original) + r"(?=\s*\()")
        if len(pattern.findall(signature)) != 1:
            continue
        qualified = f"{namespace}::{target['name']}" if namespace else target["name"]
        digest = hashlib.sha256(qualified.encode()).hexdigest()[:12]
        canonical = (
            f"ghidra_import_{sanitize_c_identifier(qualified)}_{digest}"
            f"_at_{int(str(target['address']), 0):x}"
        )
        record = {
            "name": canonical,
            "c_name": canonical,
            "original_name": target["name"],
            "library": "<EXTERNAL>::" + namespace if namespace else "<EXTERNAL>",
            "address": target["address"],
            "signature": pattern.sub(canonical, signature),
            "signature_source": provenance["signature_source"],
            "prototype_source": "import_thunk",
        }
        candidates.setdefault((*identity, target["address"]), []).append(record)
    return {
        identity: records[0]
        for identity, records in candidates.items()
        if len({record["signature"] for record in records}) == 1
    }


def native_import_call_targets(functions: Iterable[Dict]) -> Dict[str, str]:
    """Map native thunk addresses to prepared, unambiguous C import identities."""
    from clawmark.reconstruction.writer import sanitize_c_identifier

    targets = {}
    for function in functions:
        target = function.get("thunk_target") or {}
        if (
            not function.get("is_import")
            or not target.get("external")
            or target.get("unresolved_overload")
        ):
            continue
        canonical = target.get("c_name")
        if canonical is None:
            # Ordinary C imports already have their final name. Qualified or
            # overloaded names require the prepared native identity above.
            name = target.get("name", "")
            namespace = native_namespace(
                function.get("provenance", {}).get("namespace", "")
            )
            if not name or namespace or sanitize_c_identifier(name) != name:
                continue
            canonical = name
        targets[function["address"]] = canonical
    return targets


def apply_native_source_tokens(
    code: str, evidence: Dict, call_targets: Optional[Dict[str, str]] = None
) -> str:
    """Apply native types and references against one immutable source digest.

    A call's own instruction target disambiguates overloads even when a caller
    reaches several. All spans are applied together, before lexical cleanup, so
    a type replacement cannot shift the offsets used by another binding.
    """
    bindings = [
        (record, record["alias"]) for record in evidence.get("source_types", [])
    ]
    bindings.extend(
        (record, f"({record['alias']}[0])")
        for record in evidence.get("source_objects", [])
    )
    bindings.extend(
        (record, record["alias"]) for record in evidence.get("source_globals", [])
    )
    bindings.extend(
        (record, record["alias"]) for record in evidence.get("source_registers", [])
    )
    bindings.extend(
        (record, record["alias"]) for record in evidence.get("source_locals", [])
    )
    bindings.extend(
        (record, record["alias"]) for record in evidence.get("source_functions", [])
    )
    for kind in ("source_calls", "source_function_references"):
        for record in evidence.get(kind, []):
            target = (call_targets or {}).get(record["target"])
            if target:
                bindings.append((record, target))
    from clawmark.reconstruction.writer import escape_c_string

    for record in evidence.get("source_string_quotes", []):
        if record["source"] != '"':
            raise ValueError("Invalid native string quote binding")
        bindings.append((record, escape_c_string('"')))
    for record in evidence.get("source_signed_constants", []):
        bits, value = record["bits"], record["value"]
        if (
            bits not in (8, 16, 32, 64)
            or type(value) is not int
            or not (1 << (bits - 1)) <= value < (1 << bits)
            or not re.fullmatch(r"0[xX][0-9a-fA-F]+|[0-9]+", record["source"])
            or int(record["source"], 0) != value
        ):
            raise ValueError("Invalid native signed literal binding")
        bindings.append((record, f"((int{bits}_t)0x{value:x})"))
    if not bindings:
        return code
    if hashlib.sha256(code.encode()).hexdigest() != evidence.get("source_sha256"):
        raise ValueError(
            "Native source token evidence does not match the cached source"
        )
    # Independent native facts can request the same edit. Merge only exact
    # agreement; conflicting replacements and partial overlaps still fail.
    edits = set()
    for record, replacement in bindings:
        if replacement != escape_c_string('"') and not re.fullmatch(
            r"[A-Za-z_]\w*|\([A-Za-z_]\w*\[0\]\)|\(\(int(?:8|16|32|64)_t\)0x[0-9a-f]+\)",
            replacement,
        ):
            raise ValueError("Invalid native source replacement")
        for start, end in record["spans"]:
            if not 0 <= start < end <= len(code) or code[start:end] != record["source"]:
                raise ValueError(
                    "Native source token span does not match the cached source"
                )
            edits.add((start, end, replacement))
    pieces, cursor = [], 0
    for start, end, replacement in sorted(edits):
        if start < cursor:
            raise ValueError("Overlapping native source token spans")
        pieces.extend((code[cursor:start], replacement))
        cursor = end
    pieces.append(code[cursor:])
    return "".join(pieces)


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
