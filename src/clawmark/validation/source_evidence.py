"""Cached Clang source facts. Only static compiler operations are permitted."""

from functools import lru_cache
from bisect import bisect_right
import json
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Dict, Optional

from clawmark.reconstruction.store import file_hash, fingerprint
from clawmark.validation.target import compiler_flags, find_clang, target_triple


SOURCE_SCHEMA = 5
AST_LIMIT = 128 * 1024 * 1024


@lru_cache(maxsize=8)
def compiler_identity(path: str) -> str:
    return subprocess.run(
        [path, "--version"], capture_output=True, text=True, check=True, timeout=10
    ).stdout


def walk(node: Dict):
    stack = [node]
    while stack:
        item = stack.pop()
        yield item
        stack.extend(reversed(item.get("inner", [])))


def unwrap(node: Dict) -> Dict:
    while (
        node.get("kind")
        in ("ImplicitCastExpr", "CStyleCastExpr", "ParenExpr", "ConstantExpr")
        and len(node.get("inner", [])) == 1
    ):
        node = node["inner"][0]
    return node


def constant(node: Dict) -> Optional[int]:
    kind = node.get("kind")
    if kind in ("ParenExpr", "ConstantExpr") and len(node.get("inner", [])) == 1:
        return constant(node["inner"][0])
    if kind in ("ImplicitCastExpr", "CStyleCastExpr"):
        conversion = node.get("castKind")
        if conversion == "NoOp":
            return constant(node["inner"][0])
        if conversion not in ("IntegralCast", "IntegralToBoolean"):
            return None
        value = constant(node["inner"][0])
        datatype = node.get("type", {})
        name = datatype.get("desugaredQualType", datatype.get("qualType", ""))
        size = type_size(name, {})
        if value is None or size is None or name == "char":
            return None
        if conversion == "IntegralToBoolean":
            return int(bool(value))
        value &= (1 << (8 * size)) - 1
        if "unsigned" not in name and value >= 1 << (8 * size - 1):
            value -= 1 << (8 * size)
        return value
    if kind in ("IntegerLiteral", "CharacterLiteral"):
        try:
            return int(node["value"])
        except (ValueError, KeyError):
            return None
    if kind == "UnaryOperator" and node.get("opcode") in ("-", "+"):
        value = constant(node["inner"][0])
        datatype = node.get("type", {})
        name = datatype.get("desugaredQualType", datatype.get("qualType", ""))
        size = type_size(name, {})
        if value is None or size is None or name == "char":
            return None
        value = -value if node["opcode"] == "-" else value
        if "unsigned" in name:
            return value & ((1 << (8 * size)) - 1)
        # Signed overflow is undefined; it cannot establish a constant fact.
        if -(1 << (8 * size - 1)) <= value < 1 << (8 * size - 1):
            return value
    return None


def type_size(type_name: str, info: Dict) -> Optional[int]:
    name = re.sub(r"\b(const|volatile|restrict)\b", "", type_name)
    name = " ".join(name.split())
    if "*" in name:
        return info.get("abi", {}).get("pointer_size")
    fixed = {
        "char": 1,
        "signed char": 1,
        "unsigned char": 1,
        "short": 2,
        "unsigned short": 2,
        "int": 4,
        "unsigned int": 4,
        "long long": 8,
        "unsigned long long": 8,
        "float": 4,
        "double": 8,
        "_Bool": 1,
    }
    if name in ("long", "unsigned long"):
        return info.get("abi", {}).get("long_size")
    return fixed.get(name)


def pointer_location(node: Dict, info: Dict):
    node = unwrap(node)
    if node.get("kind") == "DeclRefExpr":
        return node.get("referencedDecl", {}).get("name"), 0
    if node.get("kind") == "BinaryOperator" and node.get("opcode") in ("+", "-"):
        left, right = node["inner"]
        base, offset = pointer_location(left, info)
        index = constant(right)
        pointer_type = (
            left.get("type", {})
            .get("desugaredQualType", left.get("type", {}).get("qualType", ""))
            .rstrip()
        )
        # Integer address arithmetic has no pointee scale. Leave it unknown
        # until its conversion to a memory address is independently mapped.
        if not pointer_type.endswith("*"):
            return None, None
        pointee = pointer_type.removesuffix("*").strip()
        size = type_size(pointee, info)
        if base is not None and index is not None and size is not None:
            return base, offset + (
                index * size if node["opcode"] == "+" else -index * size
            )
    return None, None


def function_facts(node: Dict, info: Dict, layouts: Optional[Dict] = None) -> Dict:
    facts = {
        "name": node["name"],
        "calls": [],
        "returns": [],
        "memory": [],
        "comparisons": [],
        "parameters": [],
        "gaps": [],
    }
    facts["parameters"] = [
        item.get("name")
        for item in node.get("inner", [])
        if item.get("kind") == "ParmVarDecl"
    ]
    source_range = node.get("range", {})
    facts["range"] = source_range
    for item in walk(node):
        kind, children = item.get("kind"), item.get("inner", [])
        if kind == "CallExpr" and children:
            callee = unwrap(children[0]).get("referencedDecl", {})
            facts["calls"].append(
                {
                    "name": callee.get("name")
                    if callee.get("kind") == "FunctionDecl"
                    else None,
                    "arity": len(children) - 1,
                    "constants": [constant(argument) for argument in children[1:]],
                    "range": item.get("range", {}),
                }
            )
        elif kind == "ReturnStmt":
            facts["returns"].append(
                {
                    "has_value": bool(children),
                    "constant": constant(children[0]) if children else None,
                }
            )
        elif kind == "BinaryOperator" and item.get("opcode") in (
            "<",
            "<=",
            ">",
            ">=",
            "==",
            "!=",
        ):
            operands = []
            for child in children:
                datatype = child.get("type", {})
                name = datatype.get("desugaredQualType", datatype.get("qualType", ""))
                unwrapped = unwrap(child)
                operands.append(
                    {
                        "variable": unwrapped.get("referencedDecl", {}).get("name")
                        if unwrapped.get("kind") == "DeclRefExpr"
                        else None,
                        "constant": constant(child),
                        "type": name,
                        "size": type_size(name, info),
                    }
                )
            facts["comparisons"].append(
                {"operator": item["opcode"], "operands": operands}
            )
        elif kind == "MemberExpr" and children and item.get("isArrow"):
            base, offset = pointer_location(children[0], info)
            datatype = children[0].get("type", {})
            typename = datatype.get("desugaredQualType", datatype.get("qualType", ""))
            tag = re.fullmatch(
                r"(?:(?:const|volatile)\s+)*(?:struct|union)\s+(\w+)\s*\*", typename
            )
            field = (
                (layouts or {}).get(tag[1], {}).get("fields", {}).get(item.get("name"))
                if tag
                else None
            )
            datatype = item.get("type", {})
            size = type_size(
                datatype.get("desugaredQualType", datatype.get("qualType", "")), info
            )
            if (
                base is not None
                and offset is not None
                and field is not None
                and size is not None
            ):
                facts["memory"].append(
                    {"base": base, "offset": offset + field["offset"], "size": size}
                )
        elif kind in ("ArraySubscriptExpr", "UnaryOperator"):
            if kind == "UnaryOperator" and item.get("opcode") != "*":
                continue
            if not children:
                continue
            base, offset = pointer_location(children[0], info)
            datatype = item.get("type", {})
            size = type_size(
                datatype.get("desugaredQualType", datatype.get("qualType", "")), info
            )
            if kind == "ArraySubscriptExpr":
                index = constant(children[1])
                offset = (
                    offset + index * size
                    if offset is not None and index is not None and size is not None
                    else None
                )
            if base is not None and offset is not None and size is not None:
                facts["memory"].append({"base": base, "offset": offset, "size": size})
        elif kind in ("RecoveryExpr", "RecoveryDecl"):
            facts["gaps"].append("clang recovery node")
    return facts


def source_facts(root: Path, info: Dict, store=None) -> Dict:
    clang = find_clang()
    if clang is None:
        return {
            "functions": {},
            "gaps": [{"kind": "unavailable", "reason": "Clang unavailable"}],
        }
    headers = {
        str(path.relative_to(root)): file_hash(str(path))
        for path in sorted(root.rglob("*.h"))
    }
    flags = compiler_flags(info, clang=True)
    layouts = source_layouts(root, info, clang, headers, store)
    functions, gaps = {}, []
    if not info.get("abi"):
        gaps.append(
            {
                "kind": "unavailable",
                "reason": "target data organization was not recovered; layout checks are limited",
            }
        )
    if not target_triple(info):
        gaps.append(
            {
                "kind": "unsupported",
                "reason": "target ABI not supported; host AST is not target proof",
            }
        )
    for source in sorted(root.rglob("*.c")):
        relative = str(source.relative_to(root))
        key = fingerprint(
            [
                SOURCE_SCHEMA,
                relative,
                file_hash(str(source)),
                headers,
                compiler_identity(clang),
                flags,
            ]
        )
        cached = store.get("source-ast", key) if store else None
        if cached is None:
            command = [
                clang,
                *flags,
                "-Xclang",
                "-ast-dump=json",
                "-Iinclude",
                "-I.",
                relative,
            ]
            with tempfile.TemporaryFile() as output:
                try:
                    result = subprocess.run(
                        command,
                        cwd=root,
                        stdout=output,
                        stderr=subprocess.PIPE,
                        timeout=60,
                    )
                    size = output.tell()
                    if size > AST_LIMIT:
                        cached = {"functions": {}, "gap": "AST exceeds size limit"}
                    else:
                        output.seek(0)
                        tree = json.load(output)
                        recovered = {}
                        for node in tree.get("inner", []):
                            if node.get("kind") != "FunctionDecl" or not any(
                                item.get("kind") == "CompoundStmt"
                                for item in node.get("inner", [])
                            ):
                                continue
                            location = node.get("loc", {})
                            if location.get("includedFrom") or location.get(
                                "file", relative
                            ) not in (relative, str(source)):
                                continue
                            facts = function_facts(node, info, layouts)
                            facts["source_file"] = relative
                            facts["translation_unit_valid"] = result.returncode == 0
                            recovered[node["name"]] = facts
                        mark_function_validity(
                            recovered,
                            result.stderr.decode("utf-8", errors="replace"),
                            source,
                            root,
                            result.returncode,
                        )
                        cached = {
                            "functions": recovered,
                            "gap": "translation unit has compiler errors"
                            if result.returncode
                            else None,
                        }
                except (OSError, subprocess.TimeoutExpired, ValueError) as error:
                    cached = {
                        "functions": {},
                        "gap": f"AST query failed: {type(error).__name__}",
                        "query_failed": True,
                    }
            if store and not cached.get("query_failed"):
                store.put("source-ast", key, cached)
        for name, facts in cached["functions"].items():
            if name in functions:
                gaps.append(
                    {
                        "kind": "unavailable",
                        "reason": f"ambiguous source definition: {name}",
                    }
                )
                functions[name] = {"gaps": ["duplicate definition"]}
            else:
                functions[name] = facts
        if cached["gap"]:
            gaps.append(
                {
                    "kind": "query_failed",
                    "source_file": relative,
                    "reason": cached["gap"],
                }
            )
    return {
        "functions": functions,
        "gaps": gaps,
        "layouts": layouts,
        "compiler": compiler_identity(clang).splitlines()[0],
        "target": target_triple(info),
    }


def mark_function_validity(
    functions: Dict, stderr: str, source: Path, root: Path, returncode: int
) -> None:
    """Do not let one broken function erase usable ASTs in its whole group."""
    starts, offset = [0], 0
    for line in source.read_bytes().splitlines(keepends=True):
        offset += len(line)
        starts.append(offset)
    spans = {}
    for name, facts in functions.items():
        begin_location = facts["range"].get("begin", {})
        end_location = facts["range"].get("end", {})
        # A return type such as stdbool.h's `bool` is a macro. Clang records
        # its spelling in the header and its expansion in this source file.
        begin = begin_location.get("expansionLoc", begin_location).get("offset")
        end = end_location.get("expansionLoc", end_location).get("offset")
        if begin is not None and end is not None:
            spans[name] = (bisect_right(starts, begin), bisect_right(starts, end))
    errors = re.findall(
        r"^(.+?):(\d+):\d+:\s*(?:fatal )?error:", stderr, flags=re.MULTILINE
    )
    invalid, global_error = set(), bool(returncode and not errors)
    source_path = source.resolve()
    source_files = {}
    for file, line in errors:
        if file not in source_files:
            path = Path(file)
            if not path.is_absolute():
                path = root / path
            source_files[file] = path.resolve() == source_path
        matched = (
            [name for name, (start, end) in spans.items() if start <= int(line) <= end]
            if source_files[file]
            else []
        )
        if not matched:
            global_error = True
        invalid.update(matched)
    for name, facts in functions.items():
        facts["function_valid"] = (
            not global_error
            and name in spans
            and name not in invalid
            and not facts["gaps"]
        )


def parse_layouts(text: str) -> Dict:
    layouts, current = {}, None
    for line in text.splitlines():
        heading = re.match(r"\s*0 \| (?:struct|union) ([A-Za-z_]\w*)$", line)
        field = re.match(r"\s*(\d+) \|   (?! )(.+?) ([A-Za-z_]\w*)$", line)
        size = re.search(r"\[sizeof=(\d+), align=(\d+)\]", line)
        if heading:
            current = {"name": heading[1], "fields": {}}
        elif "*** Dumping" in line:
            current = None
        elif current is not None and field:
            current["fields"][field[3]] = {"offset": int(field[1]), "type": field[2]}
        elif current is not None and size:
            current.update(size=int(size[1]), alignment=int(size[2]))
            layouts[current["name"]] = current
            current = None
    return layouts


def source_layouts(
    root: Path, info: Dict, clang: str, headers: Dict, store=None
) -> Dict:
    candidates = [root / "include/types.h", root / "reconstructed.h"]
    header = next((path for path in candidates if path.is_file()), None)
    if header is None or not target_triple(info):
        return {}
    flags = compiler_flags(info, clang=True)
    key = fingerprint(
        [SOURCE_SCHEMA, "layouts", headers, flags, compiler_identity(clang)]
    )
    cached = store.get("source-layouts", key) if store else None
    if cached is not None:
        return cached
    command = [
        clang,
        *flags,
        "-Xclang",
        "-fdump-record-layouts-complete",
        "-x",
        "c",
        str(header),
    ]
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=60, cwd=root
        )
    except (OSError, subprocess.TimeoutExpired):
        return {}
    layouts = parse_layouts(result.stdout) if result.returncode == 0 else {}
    if store:
        store.put("source-layouts", key, layouts)
    return layouts
