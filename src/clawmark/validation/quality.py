"""Conservative binary-to-export checks. A pass covers only named properties."""

from collections import Counter
from typing import Dict, List, Optional

from clawmark.backends.base import high_il_present
from clawmark.reconstruction.store import fingerprint


QUALITY_SCHEMA = 1


def compare_function(
    source: Dict,
    packet: Dict,
    symbols: Dict[str, str],
    import_symbols: Optional[Dict[str, Optional[str]]] = None,
) -> List[Dict]:
    checks = []

    def record(property_name, status, reason, site=None, expected=None, actual=None):
        checks.append(
            {
                "property": property_name,
                "status": status,
                "reason": reason,
                "site": site,
                "expected": expected,
                "actual": actual,
            }
        )

    if (
        not source
        or source.get("gaps")
        or not source.get("function_valid", source.get("translation_unit_valid", False))
    ):
        record("source", "unknown", "a valid, unambiguous source AST is unavailable")
        return checks
    if not packet or packet.get("origin") == "unsupported":
        record("native_evidence", "unknown", "backend does not supply native evidence")
        return checks
    calls = source.get("calls", [])
    observed = Counter(call["name"] for call in calls if call.get("name"))
    native_calls = packet.get("calls", [])

    def target_name(call):
        address = call.get("target")
        if address in symbols:
            return symbols[address]
        name = call.get("resolved_name") or call.get("name")
        if call.get("external") and name in (import_symbols or {}):
            # A short C++ import name can have one qualified C spelling. If
            # several imports share it, None leaves the call unresolved.
            return import_symbols[name]
        return name

    expected_counts = Counter(target_name(call) for call in native_calls)
    for call in native_calls:
        target = target_name(call)
        site = call.get("site")
        mapped = (
            call.get("source_token")
            and high_il_present(call)
            and call.get("certainty") == "confirmed"
        )
        if (
            not target
            or not mapped
            or call.get("kind") != "direct"
            or expected_counts[target] != 1
        ):
            record(
                "call_target",
                "unknown",
                "call site lacks unique correspondence",
                site,
                target,
            )
            continue
        if observed[target] == 1:
            record(
                "call_target",
                "pass",
                "instruction target resolves to the emitted call",
                site,
                target,
                target,
            )
        elif (
            observed[target] == 0
            and not any(call.get("name") is None for call in calls)
            and not packet.get("gaps")
        ):
            record(
                "call_target",
                "mismatch",
                "mapped native call is absent in emitted C",
                site,
                target,
                observed[target],
            )
        else:
            record(
                "call_target",
                "unknown",
                "repeated, indirect, or incomplete evidence prevents matching",
                site,
                target,
            )
        # Ordinary HighFunction operands remain inferred. Only corroborated
        # facts supplied by an evidence producer may block on arguments.
        argument_facts = call.get("confirmed_arguments")
        matched = [item for item in calls if item.get("name") == target]
        if argument_facts is not None and len(matched) == 1:
            actual = matched[0]
            expected_arity = argument_facts.get("arity")
            if expected_arity is not None:
                record(
                    "call_arity",
                    "pass" if expected_arity == actual["arity"] else "mismatch",
                    "established call argument count",
                    site,
                    expected_arity,
                    actual["arity"],
                )
            for index, value in enumerate(argument_facts.get("constants", [])):
                if value is None:
                    continue
                found = (
                    actual["constants"][index]
                    if index < len(actual["constants"])
                    else None
                )
                record(
                    "call_constant",
                    "unknown"
                    if found is None
                    else "pass"
                    if value == found
                    else "mismatch",
                    "established constant argument",
                    site,
                    value,
                    found,
                )
        elif call.get("arguments"):
            record(
                "call_arguments",
                "unknown",
                "native IL arguments are inferred, not independently corroborated",
                site,
            )
    returned = packet.get("confirmed_return")
    if returned is not None:
        actual = source.get("returns", [])
        if len(actual) == 1:
            found = actual[0]
            if returned.get("has_value") and not found["has_value"]:
                record(
                    "return_value", "mismatch", "established return value was removed"
                )
            elif returned.get("constant") is not None:
                value = found.get("constant")
                if value is not None and returned.get("bits"):
                    value &= (1 << returned["bits"]) - 1
                record(
                    "return_constant",
                    "unknown"
                    if value is None
                    else "pass"
                    if value == returned["constant"]
                    else "mismatch",
                    "established constant return",
                    expected=returned["constant"],
                    actual=value,
                )
            else:
                record(
                    "return_value",
                    "pass"
                    if found["has_value"] == returned.get("has_value")
                    else "unknown",
                    "return presence",
                )
        else:
            record(
                "return_value",
                "unknown",
                "multiple or missing return sites cannot be mapped",
            )
    else:
        record(
            "return_value", "unknown", "no independently established return contract"
        )
    for memory in packet.get("confirmed_memory", []):
        matched = [
            item for item in source.get("memory", []) if item["base"] == memory["base"]
        ]
        if len(matched) == 1:
            actual = {key: matched[0][key] for key in ("offset", "size")}
            expected = {key: memory[key] for key in ("offset", "size")}
            record(
                "memory_access",
                "pass" if actual == expected else "mismatch",
                "established memory access",
                memory.get("site"),
                expected,
                actual,
            )
        else:
            record(
                "memory_access",
                "unknown",
                "memory access correspondence is ambiguous",
                memory.get("site"),
            )
    if not packet.get("confirmed_memory"):
        record(
            "memory_layout",
            "unknown",
            "recovered layouts and native IL accesses require independent corroboration",
        )
    for gap in packet.get("gaps", []):
        record(gap.get("kind", "evidence"), "unknown", gap["reason"], gap.get("site"))
    return checks


def quality_report(
    bodies: Dict, names, ast: Dict, source_hashes: Dict, evidence: Dict
) -> Dict:
    symbols = {
        body["address"]: names.function_renames[name] for name, body in bodies.items()
    }
    for function in evidence.get("functions", []):
        target = function.get("thunk_target")
        if function.get("is_import") and target and target.get("external"):
            if not target.get("unresolved_overload"):
                symbols[function["address"]] = target.get("c_name") or target["name"]
    import_candidates = {}
    for imported in evidence.get("imports", []):
        name = imported.get("name")
        if name:
            canonical = (
                None
                if imported.get("unresolved_overload")
                else imported.get("c_name") or name
            )
            import_candidates.setdefault(name, set()).add(canonical)
    import_symbols = {
        name: next(iter(candidates)) if len(candidates) == 1 else None
        for name, candidates in import_candidates.items()
    }
    rows = []
    for name, body in bodies.items():
        emitted = names.function_renames[name]
        checks = compare_function(
            ast.get("functions", {}).get(emitted, {}),
            body.get("evidence", {}),
            symbols,
            import_symbols,
        )
        for gap in (
            evidence.get("selective", {}).get(body["address"], {}).get("gaps", [])
        ):
            checks.append(
                {
                    "property": "selective_evidence",
                    "status": "unknown",
                    "reason": gap["reason"],
                    "site": gap.get("site"),
                    "kind": gap["kind"],
                }
            )
        rows.append(
            {"address": body["address"], "emitted_name": emitted, "checks": checks}
        )
    layout_checks = []
    layout_names = Counter(
        item["name"] for item in evidence.get("layouts", {}).values()
    )
    for path, expected in evidence.get("layouts", {}).items():
        actual = ast.get("layouts", {}).get(expected["name"])
        if actual is None:
            emitted = evidence.get("type_renames", {}).get(expected["name"])
            actual = ast.get("layouts", {}).get(emitted)
        if actual and layout_names[expected["name"]] == 1:
            equal = (
                actual["size"] == expected["size"]
                and actual["alignment"] == expected["alignment"]
                and all(
                    field.get("emitted_name", field["name"]) in actual["fields"]
                    and actual["fields"][field.get("emitted_name", field["name"])][
                        "offset"
                    ]
                    == field["offset"]
                    for field in expected["fields"]
                )
            )
            status = (
                "pass"
                if equal
                else "mismatch"
                if expected.get("certainty") == "confirmed"
                else "unknown"
            )
            reason = (
                "C size/alignment/field offsets match the recovered layout"
                if equal
                else "C layout differs from recovery; inferred layouts require corroboration"
            )
        else:
            status, reason = "unknown", "layout unavailable or ambiguously named"
        layout_checks.append(
            {
                "property": "recovered_layout",
                "status": status,
                "type": path,
                "reason": reason,
            }
        )
    counts = Counter(check["status"] for row in rows for check in row["checks"])
    counts.update(check["status"] for check in layout_checks)
    return {
        "schema_version": QUALITY_SCHEMA,
        "source_hashes": source_hashes,
        "evidence_hash": fingerprint(evidence),
        "functions": rows,
        "layout_checks": layout_checks,
        "summary": {
            status: counts[status] for status in ("pass", "mismatch", "unknown")
        },
        "gaps": ast.get("gaps", []),
        "compiler": ast.get("compiler"),
        "target": ast.get("target"),
        "interpretation": "Pass applies only to the checked property; this is not semantic equivalence or scanner recall.",
    }


def mismatch_keys(report: Dict):
    keys = {
        (
            row["address"],
            item["property"],
            item.get("site"),
            fingerprint(item.get("expected")),
        )
        for row in report["functions"]
        for item in row["checks"]
        if item["status"] == "mismatch"
    }
    keys.update(
        ("type", item["type"])
        for item in report.get("layout_checks", [])
        if item["status"] == "mismatch"
    )
    return keys


def replay_quality(project: str) -> Dict:
    """Recheck current source using only the project's exported evidence."""
    import json
    from pathlib import Path
    from clawmark.reconstruction.store import file_hash
    from clawmark.reconstruction.writer import RenameMap
    from clawmark.validation.source_evidence import source_facts

    root = Path(project).resolve(strict=True)
    manifest = json.loads((root / "MANIFEST.json").read_text(encoding="utf-8"))
    evidence = json.loads((root / "EVIDENCE.json").read_text(encoding="utf-8"))
    names, bodies = RenameMap(), {}
    for function in manifest["functions"]:
        name, address = function["emitted_name"], function["address"]
        names.add_function_rename(name, name)
        bodies[name] = {
            "address": address,
            "evidence": evidence["packets"].get(address, {}),
        }
    hashes = {
        str(path.relative_to(root)): file_hash(str(path))
        for path in sorted(root.rglob("*"))
        if path.is_file() and path.suffix in (".c", ".h") and ".git" not in path.parts
    }
    return quality_report(
        bodies, names, source_facts(root, evidence["binary"]), hashes, evidence
    )


def main() -> int:
    """Replay evidence checks through the module or installed console command."""
    import argparse
    import json
    from pathlib import Path
    from clawmark.reconstruction.store import atomic_json

    parser = argparse.ArgumentParser(
        prog="clawmark-quality",
        description="Replay static quality checks without a backend or model",
    )
    parser.add_argument("project")
    parser.add_argument(
        "--report",
        help="Write a separate replay report; export provenance is unchanged",
    )
    args = parser.parse_args()
    checked = replay_quality(args.project)
    if args.report:
        destination = Path(args.report).resolve()
        if Path(args.project).resolve() in destination.parents:
            parser.error("Replay reports must be outside the owned export")
        atomic_json(destination, checked)
    print(json.dumps(checked["summary"], indent=2))
    return 1 if checked["summary"]["mismatch"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
