"""Supervised diagnostic child. Native targets are inspected, never executed."""

from contextlib import ExitStack, redirect_stdout
import json
import math
import os
from pathlib import Path
import sys
from typing import Dict

from clawmark.backends.base import BackendFailure, InputPreparationBackend
from clawmark.backends.errors import BackendError, failure_details
from clawmark.backends.symbol_files import SymbolOptions
from clawmark.inputs import InputSnapshot


def probe(packet: Dict, resources: ExitStack, observations: Dict) -> Dict:
    name = packet["backend"]
    root = Path(packet["root"])
    seconds = max(1, math.ceil(packet["seconds"]))
    observations.update(
        backend=name,
        runtime="unverified",
        target_import="unverified" if packet.get("source") else "not_requested",
        evidence="not_collected",
        decompilation="unverified",
    )
    if name == "ghidra":
        from clawmark.backends.ghidra import GhidraBackend

        backend = GhidraBackend(
            cache_dir=str(root / "cache"), symbol_options=SymbolOptions(mode="off")
        )
        backend.worker_owns_process_group = False
        backend.timeout = min(seconds, backend.timeout)
    elif name == "binaryninja":
        from clawmark.backends.binaryninja import BinaryNinjaBackend

        backend = BinaryNinjaBackend(
            cache_dir=str(root / "cache"), session_journal=root / "session.json"
        )
        backend.shared_dir = root / "staging"
        backend.timeout = min(seconds, backend.timeout)
        # Strict cleanup preserves ownership on lost GUI/relay acknowledgement.
        resources.callback(backend.close_checked)
    elif name == "radare2":
        from clawmark.backends.radare2 import RadareAnalyzer

        backend = RadareAnalyzer()
    else:
        raise ValueError("Unknown diagnostic backend")
    if name != "binaryninja":
        resources.callback(backend.close)

    if not packet.get("source"):
        if name == "ghidra":
            identity = backend.identity()
            import pyghidra

            pyghidra.start(install_dir=backend.install_dir)
            from java.lang import System

            return {
                "backend": name,
                "version": identity["version"],
                "pyghidra": identity["pyghidra"],
                "java_version": str(System.getProperty("java.version")),
                "runtime": "verified",
                "target_import": "not_requested",
                "evidence": "not_collected",
            }
        if name == "binaryninja":
            return {
                "identity": backend.identity(),
                "runtime": "verified",
                "target_import": "not_requested",
                "evidence": "not_collected",
            }
        import r2pipe

        backend.r2 = r2pipe.open("-", flags=["-2", "-N"])
        with backend.deadline(seconds):
            version = backend.r2.cmd("?V")
            if not version:
                raise BackendError("radare2 session returned no version")
        return {
            "backend": name,
            "runtime": "verified",
            "target_import": "not_requested",
            "evidence": "not_collected",
        }

    record = packet["verification"]
    snapshot = InputSnapshot(
        Path(packet["original"]),
        Path(packet["source"]),
        record["sha256"],
        record["size_bytes"],
    )
    snapshot.verify()
    observations["input"] = snapshot.verification_record()
    if isinstance(backend, InputPreparationBackend):
        # InputPreparationBackend closes on exit; strict Binary Ninja cleanup
        # must run first so its legacy best-effort close cannot erase ownership.
        resources.enter_context(backend.prepare_input(snapshot))
        if name == "binaryninja":
            resources.callback(backend.close_checked)
    with backend.deadline(seconds):
        if not backend.open_binary(str(snapshot.path), deep=False):
            if isinstance(backend, BackendFailure):
                backend.raise_last_failure()
            raise BackendError("Native target analysis did not complete")
        observations.update(runtime="verified", target_import="verified")
        info = backend.get_binary_info(str(snapshot.path))
        functions = backend.get_functions_list()
    if not info:
        raise BackendError("Native target probe returned no binary metadata")
    observations.update(
        binary={
            key: info[key]
            for key in ("format", "architecture", "bits", "endianness")
            if key in info
        },
        function_count=len(functions),
    )
    if not functions:
        raise BackendError(
            "Native target probe found no usable functions", code="no_functions"
        )
    snapshot.verify()
    # Native metadata contains input paths; publish portable observations only.
    return {
        "backend": name,
        "runtime": "verified",
        "target_import": "verified",
        "binary": {
            key: info[key]
            for key in ("format", "architecture", "bits", "endianness")
            if key in info
        },
        "function_count": len(functions),
        "decompilation": "unverified",
        "evidence": "not_collected",
        "symbols": "disabled",
        "input": snapshot.verification_record(),
    }


def main() -> int:
    # Reserve fd 1 before a native runtime can write incidental output to it.
    protocol = os.fdopen(os.dup(sys.stdout.fileno()), "w", encoding="utf-8")
    os.dup2(sys.stderr.fileno(), sys.stdout.fileno())
    resources = ExitStack()
    observations = {}
    response = {"result": observations}
    try:
        packet = json.loads(sys.stdin.read(65536))
        with redirect_stdout(sys.stderr):
            response["result"] = probe(packet, resources, observations)
    except (Exception, KeyboardInterrupt) as error:
        response.update(
            error=str(error)
            if isinstance(error, BackendError)
            else f"Native probe failed ({type(error).__name__})",
            failure=failure_details(error),
        )
    finally:
        try:
            with redirect_stdout(sys.stderr):
                resources.close()
            response["cleanup_complete"] = True
        except (Exception, KeyboardInterrupt) as error:
            response["cleanup_complete"] = False
            response.setdefault("error", "Native session cleanup failed")
            response.setdefault("failure", failure_details(error))
    protocol.write(json.dumps(response) + "\n")
    protocol.close()
    return 1 if "error" in response else 0


if __name__ == "__main__":
    raise SystemExit(main())
