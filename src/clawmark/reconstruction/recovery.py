"""Recover source roles and typed storage views from native evidence."""

from bisect import bisect_right
import hashlib
import re
from typing import Dict, List

from clawmark.backends.base import high_il_present


def recover_native_references(extracted: Dict) -> None:
    """Resolve byte-shaped import placeholders using native function addresses.

    Ghidra can represent an imported destructor in its synthetic external block
    as a one-byte global. The source token's storage address still identifies a
    confirmed import thunk. Join those facts before emitting a byte lvalue, and
    consume the complete qualified name. Cached native source stays unchanged.
    """
    from clawmark.reconstruction.symbols import (
        native_import_call_targets,
        native_name_before,
    )

    targets = native_import_call_targets(extracted["functions"])
    for body in extracted["bodies"].values():
        evidence = body.get("evidence", {})
        records = evidence.get("source_objects", [])
        if not records:
            continue
        code = body["code"]
        if hashlib.sha256(code.encode()).hexdigest() != evidence.get("source_sha256"):
            raise ValueError(
                "Native source token evidence does not match the cached source"
            )
        byte_references, function_references = {}, {}
        for record in records:
            target = targets.get(record["address"])
            for start, end in record["spans"]:
                if (
                    not 0 <= start < end <= len(code)
                    or code[start:end] != record["source"]
                ):
                    raise ValueError(
                        "Native source token span does not match the cached source"
                    )
                span = native_name_before(code[:end])
                if span is not None and span[0] <= start:
                    start = span[0]
                source = code[start:end]
                key = source, record["address"]
                if target:
                    group = function_references
                    if key not in group:
                        group[key] = {
                            "source": source,
                            "alias": target,
                            "address": record["address"],
                            "origin": "native_import_reference",
                            "certainty": "confirmed",
                            "spans": [],
                        }
                else:
                    group = byte_references
                    if key not in group:
                        group[key] = {**record, "source": source, "spans": []}
                group[key]["spans"].append([start, end])
        body["evidence"] = {
            **evidence,
            "source_objects": list(byte_references.values()),
            "source_functions": [
                *evidence.get("source_functions", []),
                *function_references.values(),
            ],
        }


def recovery_summary(bodies: Dict) -> Dict:
    """Count native transformations separately from AI naming and repairs."""
    callbacks = callback_declarations = globals_ = tail_returns = stack_references = 0
    function_references = 0
    roles = []
    for body in bodies.values():
        evidence = body.get("evidence", {})
        callbacks += sum(
            len(record["spans"])
            for record in evidence.get("source_types", [])
            if record.get("kind") == "indirect_call"
        )
        callback_declarations += sum(
            len(record["spans"])
            for record in evidence.get("source_types", [])
            if record.get("kind") == "indirect_call_declaration"
        )
        globals_ += sum(
            len(record["spans"]) for record in evidence.get("source_globals", [])
        )
        stack_references += sum(
            len(record["spans"]) for record in evidence.get("source_registers", [])
        )
        function_references += sum(
            len(record["spans"]) for record in evidence.get("source_functions", [])
        )
        if body.get("native_role"):
            roles.append(body["native_role"])
        if body.get("info", {}).get("provenance", {}).get("native_return"):
            tail_returns += 1
    return {
        "roles": roles,
        "indirect_call_casts": callbacks,
        "callback_declarations": callback_declarations,
        "typed_global_references": globals_,
        "tail_return_signatures": tail_returns,
        "stack_pointer_references": stack_references,
        "import_function_references": function_references,
    }


def global_type_declaration(record: Dict) -> str:
    """Represent odd-width undefined storage without widening its extent."""
    declaration = record["declaration"]
    unknown = re.fullmatch(
        r"typedef undefined(\d+) " + re.escape(record["type_alias"]) + r";",
        declaration,
    )
    if (
        unknown
        and int(unknown[1]) == record["size"]
        and record["size"] not in (1, 2, 4, 8)
    ):
        return f"typedef unsigned char {record['type_alias']}[{record['size']}];"
    return declaration


def global_view_declarations(
    bodies: Dict, objects: List[Dict], strings: List[Dict]
) -> List[str]:
    """Keep native global lvalues on the same exported byte storage.

    A native pointer global is a value loaded from memory, not the address
    of the byte array holding it. Type aliases also support array declarators
    without guessing their shape. Unknown/ambiguous storage stays external;
    no contents or object bound is invented to satisfy the compiler.
    """
    ranges = []
    for item in objects:
        if item.get("c_name") and item.get("name") and item.get("size", 0) > 0:
            start = int(item["address"], 0)
            raw = item.get("hex_bytes", "").replace(" ", "").replace("\n", "")
            extent = len(raw) // 2 if raw else item["size"]
            ranges.append((start, start + extent, item["c_name"]))
    for item in strings:
        value = item.get("string", "")
        # The writer emits UTF-8 literals. Do not treat converted wide strings
        # as byte-for-byte backing for a native object.
        if item.get("c_name") and len(value) >= 2:
            extent = len(value.encode("utf-8")) + 1
            if item.get("length") == extent:
                start = item.get("vaddr", item.get("paddr", 0))
                ranges.append((start, start + extent, item["c_name"]))
    ranges.sort()
    starts, maximum_ends = [], []
    for start, end, _ in ranges:
        starts.append(start)
        maximum_ends.append(max(end, maximum_ends[-1] if maximum_ends else end))

    views = {}
    for body in bodies.values():
        for record in body.get("evidence", {}).get("source_globals", []):
            alias = record["alias"]
            shape = {
                key: record[key]
                for key in ("address", "size", "type_alias", "readonly")
            }
            if alias in views and views[alias] != shape:
                raise ValueError("Conflicting native global view: " + alias)
            views[alias] = shape

    declarations, external, checked_types = [], set(), set()
    for alias, record in sorted(views.items()):
        if not all(
            re.fullmatch(r"[A-Za-z_]\w*", name)
            for name in (alias, record["type_alias"])
        ):
            raise ValueError("Invalid native global view identifier")
        address, size = int(record["address"], 0), record["size"]
        if size <= 0:
            raise ValueError("Native global view must have a known type extent")
        shape = record["type_alias"], size
        if shape not in checked_types:
            # In particular, an explicit-width pointer or padded aggregate
            # must not silently load more bytes than the native object.
            declarations.append(
                f'_Static_assert(sizeof({shape[0]}) == {size}, "native global storage extent");'
            )
            checked_types.add(shape)
        candidates = []
        index = bisect_right(starts, address) - 1
        while index >= 0 and maximum_ends[index] >= address + size:
            start, end, name = ranges[index]
            if end >= address + size:
                candidates.append((start, name))
            index -= 1
        exact = [item for item in candidates if item[0] == address]
        candidates = exact or candidates
        if len(candidates) == 1:
            start, name = candidates[0]
            storage = name if start == address else f"&{name}[{address - start}]"
        else:
            storage = f"ghidra_storage_at_{address:x}"
            if storage not in external:
                declarations.append(f"extern unsigned char {storage}[];")
                external.add(storage)
        qualifier = "const " if record["readonly"] else ""
        declarations.append(
            f"#define {alias} (*(({qualifier}{record['type_alias']} *)({storage})))"
        )
    return declarations


def startup_roles(extracted: Dict) -> Dict[str, Dict]:
    """Identify an ELF main passed by the entry routine to __libc_start_main.

    Require a confirmed external call, an unchanged native source token, and
    a native reference to the same function address. A spelling in a comment
    or an ordinary application call is insufficient. Preserve ABI types: the
    role alone does not justify changing byte arithmetic in a parameter.
    """
    from clawmark.reconstruction.writer import _masked_c_syntax

    info = extracted["binary_info"]
    if "elf" not in str(info.get("format", "")).lower():
        return {}
    by_symbol = {}
    for function in extracted["functions"]:
        if not function.get("is_import"):
            by_symbol.setdefault(
                function.get("original_name", function["name"]), []
            ).append(function)
    candidates = {}
    for body in extracted["bodies"].values():
        provenance = body.get("info", {}).get("provenance", {})
        if provenance.get("calling_convention") != "processEntry" and body[
            "address"
        ] != info.get("entry_point"):
            continue
        evidence = body.get("evidence", {})
        source = body["code"]
        if hashlib.sha256(source.encode()).hexdigest() != evidence.get("source_sha256"):
            continue
        calls = {
            call["site"]: call
            for call in evidence.get("calls", [])
            if call.get("resolved_name") == "__libc_start_main"
            and call.get("external")
            and call.get("certainty") == "confirmed"
            and high_il_present(call)
        }
        references = {item["address"] for item in evidence.get("references", [])}
        masked = _masked_c_syntax(source)
        for token in evidence.get("source_calls", []):
            call = calls.get(token.get("site"))
            if call is None or call["target"] != token.get("target"):
                continue
            for start, end in token["spans"]:
                if (
                    not 0 <= start < end <= len(source)
                    or masked[start:end] != token["source"]
                ):
                    continue
                argument = re.match(r"\s*\(\s*&?\s*([A-Za-z_]\w*)\s*,", masked[end:])
                if argument is None:
                    continue
                targets = by_symbol.get(argument.group(1), [])
                if len(targets) != 1 or targets[0]["address"] not in references:
                    continue
                target = targets[0]
                if target["name"] not in extracted["bodies"]:
                    continue
                candidates[target["name"]] = {
                    "role": "main",
                    "origin": "native_startup_argument",
                    "certainty": "inferred",
                    "caller": body["address"],
                    "call_site": call["site"],
                    "runtime": "__libc_start_main",
                    "address": target["address"],
                }
    # Multiple startup candidates are ambiguous; do not choose by enumeration.
    return candidates if len(candidates) == 1 else {}
