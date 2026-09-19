"""Binary-scoped reference retrieval and dependency-aware repair scheduling."""

import heapq
import json
import re
from typing import Dict, List

from clawmark.reconstruction.store import fingerprint


def index_extraction(store, scope: str, extracted: Dict) -> None:
    from clawmark.reconstruction.writer import _masked_c_syntax, type_definition_names

    digest = fingerprint(
        [
            2,
            extracted["bodies"],
            extracted["types"],
            extracted.get("layouts", {}),
            extracted["imports"],
            extracted["strings"],
            extracted["objects"],
            extracted["call_graph"],
        ]
    )
    if store.get("evidence-index", scope) == digest:
        return
    nodes, links, names, addresses = [], [], {}, {}
    for kind, records in (
        ("import", extracted["imports"]),
        ("string", extracted["strings"]),
        ("global", extracted["objects"]),
    ):
        for index, record in enumerate(records):
            identity = f"{kind}:{index}"
            nodes.append((identity, kind, record))
            if record.get("name"):
                names.setdefault(record["name"], set()).add(identity)
            if record.get("vaddr") is not None:
                addresses.setdefault(int(record["vaddr"]), set()).add(identity)
    for index, declaration in enumerate(extracted["types"]):
        identity = f"type:{index}"
        nodes.append((identity, "type", {"declaration": declaration}))
        for name in type_definition_names(declaration):
            names.setdefault(name.split()[-1], set()).add(identity)
    for path, layout in extracted.get("layouts", {}).items():
        identity = f"layout:{path}"
        nodes.append((identity, "layout", layout))
        names.setdefault(layout["name"], set()).add(identity)
    for name, body in extracted["bodies"].items():
        nodes.append(
            (
                f"function:{name}",
                "function",
                {
                    "name": name,
                    "address": body["address"],
                    "signature": body["signature"],
                },
            )
        )
    for name, body in extracted["bodies"].items():
        for callee in extracted["call_graph"].get(name, []):
            if callee in extracted["bodies"]:
                links.append((name, f"function:{callee}", "calls"))
        # Token membership is a fallback for backends without native references;
        # it never searches string contents or includes every recovered type.
        targets = set()
        for token in re.findall(r"[A-Za-z_]\w*", _masked_c_syntax(body["code"])):
            targets.update(names.get(token, ()))
        evidence = body.get("evidence", {})
        for reference in evidence.get("references", []):
            targets.update(addresses.get(int(reference["address"], 16), ()))
        for datatype in evidence.get("types", []):
            for token in re.findall(r"[A-Za-z_]\w*", datatype):
                targets.update(names.get(token, ()))
        links.extend((name, target, "references") for target in targets)
    store.index_evidence(
        scope,
        nodes,
        links,
        [
            (name, identity)
            for name, identities in names.items()
            for identity in identities
        ],
    )
    store.put("evidence-index", scope, digest)


def pack_context(
    info: Dict, records: List[Dict], diagnostics: str, limit: int, string_limit: int
) -> str:
    """Keep each included record intact and account for every omission."""
    diagnostic_tokens = set(re.findall(r"[A-Za-z_]\w*", diagnostics))
    records = sorted(
        records,
        key=lambda record: (
            not bool(
                diagnostic_tokens & set(re.findall(r"[A-Za-z_]\w*", json.dumps(record)))
            ),
            {
                "type": 0,
                "layout": 0,
                "function": 1,
                "import": 2,
                "global": 3,
                "string": 4,
            }.get(record["kind"], 5),
        ),
    )
    payload = {"abi": info, "records": [], "omitted_records": len(records)}
    for record in records:
        if (
            record.get("kind") == "string"
            and len(record.get("string", "").encode("utf-8")) > string_limit
        ):
            continue
        candidate = {
            **payload,
            "records": [*payload["records"], record],
            "omitted_records": payload["omitted_records"] - 1,
        }
        if len(json.dumps(candidate, ensure_ascii=False).encode("utf-8")) <= limit:
            payload = candidate
    rendered = json.dumps(payload, ensure_ascii=False)
    if len(rendered.encode("utf-8")) > limit:
        rendered = json.dumps(
            {"omitted_records": len(records), "gap": "ABI exceeds context limit"}
        )
    return rendered if len(rendered.encode("utf-8")) <= limit else ""


def dependency_order(
    graph: Dict[str, List[str]], addresses: Dict[str, str]
) -> List[List[str]]:
    """Iterative SCC condensation, then callee-first stable impact ordering."""
    nodes = set(addresses)
    adjacency = {node: sorted(set(graph.get(node, [])) & nodes) for node in nodes}
    reverse = {node: [] for node in nodes}
    for node, targets in adjacency.items():
        for target in targets:
            reverse[target].append(node)
    seen, finished = set(), []
    for start in sorted(nodes):
        if start in seen:
            continue
        seen.add(start)
        stack = [(start, iter(adjacency[start]))]
        while stack:
            node, edges = stack[-1]
            target = next(edges, None)
            if target is None:
                finished.append(node)
                stack.pop()
            elif target not in seen:
                seen.add(target)
                stack.append((target, iter(adjacency[target])))
    groups, owners = [], {}
    for start in reversed(finished):
        if start in owners:
            continue
        index, group, stack = len(groups), [], [start]
        owners[start] = index
        while stack:
            node = stack.pop()
            group.append(node)
            for target in reverse[node]:
                if target not in owners:
                    owners[target] = index
                    stack.append(target)
        groups.append(sorted(group, key=lambda node: int(addresses[node], 0)))
    dependencies = [set() for _ in groups]
    users = [set() for _ in groups]
    for node, targets in adjacency.items():
        for target in targets:
            a, b = owners[node], owners[target]
            if a != b:
                dependencies[a].add(b)
                users[b].add(a)

    def priority(index):
        return (
            -sum(len(groups[user]) for user in users[index]),
            int(addresses[groups[index][0]], 0),
            index,
        )

    ready = [priority(index) for index, deps in enumerate(dependencies) if not deps]
    heapq.heapify(ready)
    result = []
    while ready:
        _, _, index = heapq.heappop(ready)
        result.append(groups[index])
        for user in users[index]:
            dependencies[user].remove(index)
            if not dependencies[user]:
                heapq.heappush(ready, priority(user))
    return result
