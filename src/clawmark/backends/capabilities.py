"""Lazy descriptions of implemented operations, independent of engine startup."""

from dataclasses import asdict, dataclass
from typing import Dict, Tuple

from clawmark.backends.base import BACKENDS
from clawmark.backends.errors import InvalidSettings


@dataclass(frozen=True)
class Capability:
    operation: str
    support: str
    limitations: Tuple[str, ...] = ()


def backend_capabilities(backend: str) -> Dict:
    if backend not in BACKENDS:
        raise InvalidSettings("Backend must be ghidra, binaryninja, or radare2")
    operations = [
        Capability("metadata", "supported"),
        Capability(
            "decompilation",
            "supported",
            ("Coverage depends on the target and native analysis.",),
        ),
        Capability(
            "references", "supported", ("Unresolved references remain unknown.",)
        ),
        Capability(
            "call_graph",
            "supported",
            ("Indirect targets and omitted edges remain unknown.",),
        ),
    ]
    for operation in ("type_layouts", "basic_evidence", "selective_evidence"):
        operations.append(
            Capability(
                operation,
                "unsupported" if backend == "radare2" else "supported",
                ("This adapter does not export native layout/IL evidence.",)
                if backend == "radare2"
                else (
                    "Evidence is available only after extraction; gaps and provenance are retained.",
                ),
            )
        )
    restrictions = ["Static analysis only; target programs are never executed."]
    if backend == "ghidra":
        restrictions.append(
            "Pinned Ghidra/PyGhidra pair; serialized isolated JVM worker."
        )
    elif backend == "binaryninja":
        restrictions.append(
            "Binary Ninja 6.x GUI with the matching ClawMark bridge; one owned session."
        )
    else:
        restrictions.append(
            "Decompiler plugin availability is separate from radare2 installation."
        )
    return {
        "backend": backend,
        "operations": [asdict(operation) for operation in operations],
        "restrictions": restrictions,
        "readiness": "unverified",
        "target_applicability": "unknown",
        "evidence": "not_collected",
    }
