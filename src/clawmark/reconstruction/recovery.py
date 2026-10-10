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
    function_references = internal_function_references = 0
    roles, decompile_recoveries = [], []
    for body in bodies.values():
        evidence = body.get("evidence", {})
        if evidence.get("decompilation_recovery"):
            decompile_recoveries.append(
                {"address": body["address"], **evidence["decompilation_recovery"]}
            )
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
        internal_function_references += sum(
            len(record["spans"])
            for record in evidence.get("source_function_references", [])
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
        "internal_function_references": internal_function_references,
        "decompile_recoveries": decompile_recoveries,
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
    """Identify startup roles backed by native entry and call evidence.

    Require a confirmed external call, an unchanged native source token, and
    a native reference to the same function address. A spelling in a comment
    or an ordinary application call is insufficient. Preserve ABI types: the
    role alone does not justify changing byte arithmetic in a parameter.
    """
    from clawmark.reconstruction.writer import _masked_c_syntax

    info = extracted["binary_info"]
    if info.get("entry_point_origin") == "pe_header":
        return _pe_startup_roles(extracted)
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


def _source_startup_calls(body: Dict) -> list:
    """Join native calls to unchanged C tokens, never names in comments."""
    from clawmark.reconstruction.writer import _masked_c_syntax

    source = body["code"]
    evidence = body.get("evidence", {})
    if hashlib.sha256(source.encode()).hexdigest() != evidence.get("source_sha256"):
        return []
    masked = _masked_c_syntax(source)
    calls = {
        call["site"]: call
        for call in evidence.get("calls", [])
        if call.get("certainty") == "confirmed" and high_il_present(call)
    }
    result = []
    for token in evidence.get("source_calls", []):
        call = calls.get(token.get("site"))
        if call is None or call.get("target") != token.get("target"):
            continue
        for start, end in token.get("spans", []):
            if 0 <= start < end <= len(source) and masked[start:end] == token["source"]:
                result.append({**call, "source_start": start, "source_end": end})
    return sorted(result, key=lambda call: call["source_start"])


def startup_parameter_renames(code: str, role: Dict) -> Dict[str, str]:
    """Name existing PE startup parameters without adding or changing ABI types."""
    from clawmark.reconstruction.writer import (
        _function_definition_name_span,
        _masked_c_syntax,
        filter_variable_renames,
    )

    if role.get("origin") not in ("pe_header", "native_crt_startup"):
        return {}
    parameters = {
        "driver_startup": ("driver_object", "registry_path"),
        "dll_entry": ("module_handle", "reason", "reserved"),
        "main": ("argc", "argv", "envp"),
        "wmain": ("argc", "argv", "envp"),
        "application_main": ("argc", "argv", "envp"),
    }.get(role["role"])
    span = _function_definition_name_span(code)
    if not parameters or span is None:
        return {}
    syntax = _masked_c_syntax(code)
    # These ABI entry points take scalar/pointer parameters. Leave complex or
    # contradictory declarations alone, and never rename an unrelated local.
    match = re.match(r"\s*\(([^()]*)\)", syntax[span[1] :])
    if match is None:
        return {}
    declarations = match[1].split(",")
    if len(declarations) > len(parameters) or "..." in match[1]:
        return {}
    proposed = {}
    for index, (declaration, name) in enumerate(zip(declarations, parameters), 1):
        old = f"param_{index}"
        if re.search(r"\b" + old + r"\s*$", declaration):
            proposed[old] = name
    return filter_variable_renames(code, proposed)


def _crt_returned_calls(
    body: Dict, calls: list, environment: Dict, cleanup: Dict
) -> list:
    """Find the call whose unmodified result is returned after CRT cleanup.

    Optimized main routines can lose unused argc/argv parameters. Follow only
    simple local assignments and scalar casts in the original, token-verified
    source. Reassignment, arithmetic, address-taking, or multiple possible call
    origins cannot establish this role.
    """
    from clawmark.reconstruction.writer import _masked_c_syntax

    syntax = _masked_c_syntax(body["code"])
    assignments = list(re.finditer(r"\b([A-Za-z_]\w*)\s*=(?!=)\s*([^;]+);", syntax))
    result = {}
    for returned in re.finditer(r"\breturn\s+([A-Za-z_]\w*)\s*;", syntax):
        if returned.start() < cleanup["source_end"]:
            continue
        variable, limit, seen = returned[1], returned.start(), set()
        for _ in range(8):
            if variable in seen:
                break
            seen.add(variable)
            writes = [
                match
                for match in assignments
                if match[1] == variable
                and environment["source_end"] < match.start() < limit
            ]
            if len(writes) != 1:
                break
            written = writes[0]
            after = syntax[written.end() : returned.start()]
            if re.search(
                r"\b" + re.escape(variable) + r"\s*(?:\+\+|--|[-+*/%&|^]=)", after
            ) or re.search(r"(?:&|\+\+|--)\s*" + re.escape(variable) + r"\b", after):
                break
            expression = written[2].strip()
            expression = re.sub(r"^(?:\(\s*[A-Za-z_]\w*\s*\)\s*)+", "", expression)
            if re.fullmatch(r"[A-Za-z_]\w*", expression):
                variable, limit = expression, written.start()
                continue
            # Native call tokens locate the exact RHS call; a textual function
            # spelling alone, including a nested call, is insufficient.
            matches = [
                call
                for call in calls
                if environment["source_end"]
                < call["source_start"]
                < cleanup["source_start"]
                and written.start(2) <= call["source_start"] < written.end(2)
                and not call.get("external")
            ]
            if len(matches) != 1:
                break
            call = matches[0]
            token = syntax[call["source_start"] : call["source_end"]]
            opening = re.match(re.escape(token) + r"\s*\(", expression)
            if opening:
                depth = 1
                for position in range(opening.end(), len(expression)):
                    depth += (expression[position] == "(") - (
                        expression[position] == ")"
                    )
                    if depth == 0:
                        if not expression[position + 1 :].strip():
                            result[call["site"]] = call
                        break
            break
    return list(result.values())


def _pe_startup_roles(extracted: Dict) -> Dict[str, Dict]:
    """Separate PE loader entries from MSVC's narrow/wide application main.

    A loader address alone establishes only a startup role. Main additionally
    requires a reachable, natively identified MSVC startup routine and a unique
    call with argc/argv widths between environment setup and managed-app cleanup.
    This deliberately leaves unfamiliar CRTs and ambiguous candidates alone.
    """
    info = extracted["binary_info"]
    by_address = {
        body["address"]: (name, body) for name, body in extracted["bodies"].items()
    }
    entry = by_address.get(info.get("entry_point"))
    if entry is None:
        return {}
    name, body = entry
    pe = info.get("pe", {})
    libraries = {
        item.get("library", "").lower() for item in extracted.get("imports", [])
    }
    role = "pe_entry"
    if pe.get("subsystem") == 1 and any(
        library in libraries for library in ("ntoskrnl.exe", "ntkrnlpa.exe", "wdm.sys")
    ):
        role = "driver_startup"
    elif pe.get("is_dll"):
        role = "dll_entry"
    roles = {
        name: {
            "role": role,
            "origin": "pe_header",
            "certainty": "confirmed",
            "address": body["address"],
            "entry_rva": pe.get("entry_rva"),
        }
    }
    if role != "pe_entry" or pe.get("subsystem") != 3:
        return roles

    # Only native instruction targets reachable from the loader entry establish
    # a startup chain. A similarly named function elsewhere is insufficient.
    reachable, pending = {}, {body["address"]}
    for _ in range(4):
        following = set()
        for address in sorted(pending):
            if address in reachable or address not in by_address:
                continue
            _, caller = by_address[address]
            calls = _source_startup_calls(caller)
            reachable[address] = calls
            following.update(
                call["target"] for call in calls if not call.get("external")
            )
        pending = following - reachable.keys()
        if not pending or len(reachable) + len(pending) > 128:
            break

    candidates = {}
    for address, calls in reachable.items():
        _, caller = by_address[address]
        function = caller.get("info", {})
        if function.get(
            "original_name", function.get("name")
        ) != "__scrt_common_main_seh" or function.get("provenance", {}).get(
            "symbol_source"
        ) not in ("ANALYSIS", "IMPORTED", "USER_DEFINED"):
            continue
        environment_names = {
            "__get_initial_narrow_environment",
            "__get_initial_wide_environment",
            "_get_initial_narrow_environment",
            "_get_initial_wide_environment",
        }
        environments = []
        for call in calls:
            spelling = call.get("resolved_name", "").removeprefix("FID_conflict:")
            if spelling not in environment_names:
                continue
            target = by_address.get(call["target"])
            aliases = target[1].get("info", {}).get("aliases", []) if target else []
            # MSVC narrow/wide environment getters can have identical machine
            # code. A Function ID conflict establishes a main-like call, but
            # cannot select main versus wmain. Retain that uncertainty.
            variants = {spelling, *aliases} & environment_names
            kinds = {"wmain" if "wide" in variant else "main" for variant in variants}
            if (
                call.get("resolved_name", "").startswith("FID_conflict:")
                and len(variants) < 2
            ):
                continue
            environments.append({**call, "main_variants": sorted(kinds)})
        cleanup = [
            call
            for call in calls
            if call.get("resolved_name") == "__scrt_is_managed_app"
        ]
        if len(environments) != 1:
            continue
        environment = environments[0]
        managed = cleanup[0] if len(cleanup) == 1 else None
        matches = []
        for call in calls:
            widths = [argument.get("size") for argument in call.get("arguments", [])]
            pointer_size = info.get("bits", 0) // 8
            if (
                managed is not None
                and environment["source_end"]
                < call["source_start"]
                < managed["source_start"]
                and not call.get("external")
                and call["target"] in by_address
                and widths in ([4, pointer_size], [4, pointer_size, pointer_size])
                and pointer_size in (4, 8)
            ):
                matches.append(call)
        proof = "argc_argv_widths"
        if not matches:
            shutdown = [
                call
                for call in calls
                if call.get("resolved_name") == "__scrt_uninitialize_crt"
            ]
            if len(shutdown) == 1:
                managed = shutdown[0]
                matches = [
                    call
                    for call in _crt_returned_calls(caller, calls, environment, managed)
                    if call["target"] in by_address
                ]
                proof = "returned_crt_exit_status"
        if len(matches) != 1:
            continue
        call = matches[0]
        target, _ = by_address[call["target"]]
        candidates[target] = {
            "role": environment["main_variants"][0]
            if len(environment["main_variants"]) == 1
            else "application_main",
            "main_variants": environment["main_variants"],
            "origin": "native_crt_startup",
            "proof": proof,
            "certainty": "inferred",
            "address": call["target"],
            "caller": address,
            "call_site": call["site"],
            "runtime": "__scrt_common_main_seh",
            "entry_point": info["entry_point"],
            "environment_site": environment["site"],
            "cleanup_site": managed["site"],
        }
    if len(candidates) == 1:
        roles.update(candidates)
    return roles
