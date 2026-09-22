"""Paired static backend comparison with a compiler-produced source oracle.

No sample is executed. Both backends use the same fixed implementation, zero
model calls, sequential runs, and independent caches. Accuracy checks measure
entry/call recovery and C validity, not complete semantic equivalence or SAST
recall. The original symbol table and disassembly are withheld from backends.
"""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
from typing import Dict, List, Optional, Set, Tuple

from clawmark.backends.base import BACKENDS
from clawmark.reconstruction.store import atomic_json, file_hash, fingerprint
from clawmark.reconstruction.writer import _masked_c_syntax
from clawmark.validation.source_evidence import compiler_identity
from clawmark.validation.target import compiler_flags, find_clang, project_info


REPOSITORY = Path(__file__).resolve().parents[1]
SINK_ARGUMENTS = {
    "bench_copy_unchecked": ("strcpy", 2),
    "bench_copy_bounded": ("memcpy", 3),
    "bench_format_unchecked": ("printf", 1),
    "bench_format_bounded": ("printf", 2),
    "bench_alloc_product": ("malloc", 1),
    "bench_alloc_guarded": ("malloc", 1),
    "bench_after_free": ("free", 1),
    "bench_command": ("system", 1),
}


def implementation_hashes() -> Dict[str, str]:
    paths = [REPOSITORY / "clawmark.py", *(REPOSITORY / "src/clawmark").rglob("*.py")]
    return {
        path.relative_to(REPOSITORY).as_posix(): file_hash(str(path))
        for path in sorted(paths)
    }


def checked_output(command: List[str]) -> str:
    return subprocess.run(
        command, check=True, capture_output=True, text=True, timeout=60
    ).stdout


def source_oracle(binary: Path) -> Dict:
    """Use the pre-strip ELF's symbols and machine calls as independent truth."""
    symbols = {}
    for line in checked_output(
        ["nm", "-n", "-S", "--defined-only", str(binary)]
    ).splitlines():
        fields = line.split()
        if len(fields) == 4 and fields[2] in ("t", "T", "w", "W"):
            address, size, _, name = fields
            symbols[int(address, 16)] = {"name": name, "size": int(size, 16)}
        elif len(fields) == 3 and fields[1] in ("t", "T", "w", "W"):
            symbols[int(fields[0], 16)] = {"name": fields[2], "size": 0}
    expected = {
        address: entry
        for address, entry in symbols.items()
        if entry["name"].startswith("bench_") or entry["name"] == "main"
    }
    if len(expected) != 17:
        raise RuntimeError(
            f"Expected 16 benchmark functions and main, found {len(expected)}"
        )
    text_start = text_end = None
    for line in checked_output(["objdump", "-h", str(binary)]).splitlines():
        fields = line.split()
        if len(fields) > 5 and fields[1] == ".text":
            text_start = int(fields[3], 16)
            text_end = text_start + int(fields[2], 16)
    if text_start is None:
        raise RuntimeError("The fixture has no .text section")
    disassembly = checked_output(
        ["objdump", "-d", "-w", "--no-show-raw-insn", str(binary)]
    )
    caller = None
    edges, sinks = set(), set()
    for line in disassembly.splitlines():
        label = re.match(r"^([0-9a-fA-F]+) <([^>]+)>:", line)
        if label:
            caller = int(label[1], 16)
            continue
        target = re.search(r"\b(callq?|jmpq?)\s+([0-9a-fA-F]+)\s+<([^>]+)>", line)
        if target is None or caller not in expected:
            continue
        address = int(target[2], 16)
        if address in expected and (caller != address or target[1].startswith("call")):
            edges.add((expected[caller]["name"], expected[address]["name"]))
        imported = target[3].split("@")[0]
        if imported in {value[0] for value in SINK_ARGUMENTS.values()}:
            sinks.add((expected[caller]["name"], imported))
    for name, (sink, _) in SINK_ARGUMENTS.items():
        if (name, sink) not in sinks:
            raise RuntimeError(
                f"Compiler removed expected oracle operation: {name} -> {sink}"
            )
    return {
        "functions": {hex(address): entry for address, entry in expected.items()},
        "all_text_entries": sorted(
            hex(address) for address in symbols if text_start <= address < text_end
        ),
        "text_range": [text_start, text_end],
        "direct_edges": sorted(edges),
        "sink_edges": sorted(sinks),
        "disassembly": disassembly,
    }


def build_fixtures(root: Path) -> List[Dict]:
    root.mkdir()
    source = REPOSITORY / "benchmarks/fixtures/comparison_fixture.c"
    cases = []
    for optimization in ("O0", "O2"):
        original = root / f"fixture-{optimization}-symbols"
        command = [
            "gcc",
            "-std=gnu17",
            f"-{optimization}",
            "-fno-builtin",
            "-fno-stack-protector",
            "-fno-pie",
            "-no-pie",
            "-fno-ipa-icf",
            "-U_FORTIFY_SOURCE",
            "-D_FORTIFY_SOURCE=0",
            str(source),
            "-o",
            str(original),
        ]
        checked_output(command)
        oracle = source_oracle(original)
        oracle["compile_command"] = command
        oracle["source_sha256"] = file_hash(str(source))
        oracle_path = root / f"oracle-{optimization}.json"
        atomic_json(oracle_path, oracle)
        (root / f"oracle-{optimization}.asm").write_text(
            oracle["disassembly"], encoding="utf-8"
        )
        stripped = root / f"fixture-{optimization}-stripped"
        shutil.copyfile(original, stripped)
        checked_output(["strip", "--strip-all", str(stripped)])
        for binary in (original, stripped):
            cases.append(
                {
                    "label": binary.name,
                    "binary": str(binary),
                    "oracle": str(oracle_path),
                    "category": "source-oracle",
                }
            )
    return cases


def terminate_owned_tree(process: subprocess.Popen):
    """Stop owned descendants, including Ghidra's separate process session."""
    pending, descendants = [process.pid], []
    while pending:
        pid = pending.pop()
        if pid in descendants:
            continue
        descendants.append(pid)
        for path in Path(f"/proc/{pid}/task").glob("*/children"):
            try:
                pending.extend(map(int, path.read_text().split()))
            except (FileNotFoundError, ProcessLookupError):
                pass
    # The benchmark root and worker each start a session. Killing only the
    # root's process group would leave the worker consuming CPU and memory.
    for pid in descendants:
        try:
            if os.getpgid(pid) == pid:
                os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    process.wait(timeout=10)


def extracted_facts(
    cache: Path, extraction_key: Optional[str] = None
) -> Optional[Dict]:
    database = cache / "state.sqlite3"
    if not database.exists():
        return None
    with sqlite3.connect(f"file:{database}?mode=ro", uri=True) as connection:
        row = connection.execute(
            "SELECT digest FROM artifacts WHERE stage='extraction'"
            + (" AND key=?" if extraction_key else ""),
            (extraction_key,) if extraction_key else (),
        ).fetchone()
        if row is None:
            return None
        facts = json.loads((cache / "objects" / (row[0] + ".json")).read_text())
    if fingerprint(facts) != row[0]:
        raise RuntimeError("Benchmark cache object failed its integrity check")
    return facts


def c_calls(source: str) -> List[Tuple[str, List[str]]]:
    """Extract call spellings and complete arguments, ignoring comments/strings."""
    masked = _masked_c_syntax(source)
    start = masked.find("{") + 1
    calls = []
    # A named external function can be spelled printf(...), (printf)(...),
    # or (*printf)(...). In particular, pdg uses the last form for tail calls.
    # Preserve radare's dotted pseudocode names when scoring original bodies.
    identifier = r"[A-Za-z_]\w*(?:\.[A-Za-z0-9_]+)*"
    patterns = (rf"\b({identifier})\s*\(", rf"\(\s*\*?\s*({identifier})\s*\)\s*\(")
    matches = sorted(
        (
            match
            for pattern in patterns
            for match in re.finditer(pattern, masked[start:])
        ),
        key=lambda match: match.end(),
    )
    for match in matches:
        name = match[1]
        if name in ("if", "while", "for", "switch", "sizeof", "_Alignof", "return"):
            continue
        opening = start + match.end() - 1
        depth, argument, args = 1, opening + 1, []
        for position in range(opening + 1, len(masked)):
            char = masked[position]
            if char in "([{":
                depth += 1
            elif char in ")]}":
                depth -= 1
            if depth == 0:
                if source[argument:position].strip():
                    args.append(source[argument:position].strip())
                calls.append((name, args))
                break
            if char == "," and depth == 1:
                args.append(source[argument:position].strip())
                argument = position + 1
    return calls


def recovery_counts(expected: Set, actual: Set) -> Dict:
    matched = expected & actual
    return {
        "expected": len(expected),
        "recovered": len(matched),
        "missing": sorted(expected - actual),
        "extra": sorted(actual - expected),
        "recall": len(matched) / len(expected) if expected else None,
        "precision": len(matched) / len(actual) if actual else None,
    }


def score_accuracy(output: Path, cache: Path, oracle_path: str) -> Dict:
    oracle = json.loads(Path(oracle_path).read_text())
    manifest = json.loads((output / "MANIFEST.json").read_text())
    facts = extracted_facts(cache, manifest.get("extraction_key"))
    if facts is None:
        return {"error": "No completed extraction to score"}
    if manifest.get("failure") or not manifest.get("binary", {}).get("image_base"):
        return {
            "error": "Reconstruction failed before source provenance was available",
            "failure": manifest.get("failure"),
        }
    truth = {
        int(address, 16): entry["name"]
        for address, entry in oracle["functions"].items()
    }
    records = {int(entry["address"], 16): entry for entry in manifest["functions"]}
    found = {int(entry["address"], 16) for entry in facts["functions"]}
    # Fixtures are non-PIE. Refuse to silently score an unexpected rebasing.
    if int(manifest["binary"]["image_base"], 16) != 0x400000:
        raise RuntimeError(
            "Unexpected fixture image base; addresses require normalization"
        )
    start, end = oracle["text_range"]
    all_text = {int(address, 16) for address in oracle["all_text_entries"]}
    text_found = {address for address in found if start <= address < end}
    native_names = {
        entry["name"]: truth.get(int(entry["address"], 16))
        for entry in facts["functions"]
    }
    native_edges = {
        (native_names[caller], native_names[callee])
        for caller, callees in facts["call_graph"].items()
        if native_names.get(caller)
        for callee in callees
        if native_names.get(callee)
    }
    # Compare the original decompiler spellings as well as the exported names.
    # This exposes alias/linkage losses in ClawMark without attributing them
    # to the decompiler. Original symbol spellings are unique in this fixture.
    raw_names = {}
    for function in facts["functions"]:
        name = truth.get(int(function["address"], 16))
        if name:
            alias = function["original_name"]
            if alias in raw_names and raw_names[alias] != name:
                raise RuntimeError(f"Ambiguous fixture symbol alias: {alias}")
            raw_names[alias] = name
    raw_edges = {
        (native_names[caller], raw_names[callee])
        for caller, body in facts["bodies"].items()
        if native_names.get(caller)
        for callee, _ in c_calls(body["code"])
        if callee in raw_names
    }
    emitted_names = {
        record["emitted_name"]: truth[address]
        for address, record in records.items()
        if address in truth
    }
    evidence, emitted_edges = {}, set()
    source_cache = {}
    compiler = find_clang()
    if not compiler:
        raise RuntimeError("Clang is required for target-aware comparison scoring")
    target = project_info(str(output))
    for address, name in truth.items():
        record = records.get(address)
        if record is None or record["source_file"] is None:
            evidence[name] = {"emitted": False}
            continue
        path = output / record["source_file"]
        if path not in source_cache:
            source_cache[path] = path.read_text().splitlines()
        lines = source_cache[path]
        source = "\n".join(lines[record["start_line"] - 1 : record["end_line"]])
        calls = c_calls(source)
        emitted_edges.update(
            (name, emitted_names[called])
            for called, _ in calls
            if called in emitted_names
        )
        entry = {
            "emitted": True,
            "address": hex(address),
            "disposition": record["disposition"],
            "source_file": record["source_file"],
            "start_line": record["start_line"],
            "source": source,
            "calls": calls,
        }
        if name in SINK_ARGUMENTS:
            sink, arity = SINK_ARGUMENTS[name]
            observed = [arguments for called, arguments in calls if called == sink]
            entry["sink_check"] = {
                "name": sink,
                "expected_arguments": arity,
                "observed_arguments": observed,
                "retained_with_expected_arity": any(
                    len(arguments) == arity for arguments in observed
                ),
            }
        prefix = []
        for line in lines:
            if line.startswith("/* Original:"):
                break
            prefix.append(line)
        with tempfile.TemporaryDirectory(prefix="clawmark-accuracy-c-") as directory:
            fragment = Path(directory) / "function.c"
            fragment.write_text("\n".join(prefix) + "\n" + source + "\n")
            checked = subprocess.run(
                [
                    compiler,
                    *compiler_flags(target, clang=True),
                    f"-I{output / 'include'}",
                    str(fragment),
                ],
                capture_output=True,
                text=True,
                timeout=60,
            )
        entry["strict_compiler_pass"] = checked.returncode == 0
        entry["strict_compiler_diagnostics"] = checked.stderr
        entry["strict_compiler"] = compiler_identity(compiler).splitlines()[0]
        evidence[name] = entry
    # Retain the literal edge score, and separately account for proven omitted
    # import thunks whose incoming calls now resolve to the recorded external.
    redirected_edges = set()
    for function in facts["functions"]:
        destination = function.get("thunk_target")
        address = int(function["address"], 16)
        if (
            address not in truth
            or not function.get("is_import")
            or not destination
            or not destination.get("external")
        ):
            continue
        for caller, targets in facts["call_graph"].items():
            caller_name = native_names.get(caller)
            if function["name"] in targets and caller_name in evidence:
                if any(
                    called == destination["name"]
                    for called, _ in evidence[caller_name].get("calls", [])
                ):
                    redirected_edges.add((caller_name, truth[address]))
    expected_edges = {tuple(edge) for edge in oracle["direct_edges"]}
    result = {
        "application_entries": recovery_counts(set(truth), found & set(truth)),
        "text_entries": recovery_counts(all_text, text_found),
        "native_direct_edges": recovery_counts(expected_edges, native_edges),
        "raw_c_direct_edges": recovery_counts(expected_edges, raw_edges),
        "emitted_direct_edges": recovery_counts(expected_edges, emitted_edges),
        "emitted_edges_with_thunk_redirection": recovery_counts(
            expected_edges, emitted_edges | redirected_edges
        ),
        "thunk_redirected_edges": sorted(redirected_edges),
        "sink_argument_checks": {
            "passed": sum(
                entry.get("sink_check", {}).get("retained_with_expected_arity", False)
                for entry in evidence.values()
            ),
            "total": len(SINK_ARGUMENTS),
        },
        "strict_compiler_functions": {
            "passed": sum(
                entry.get("strict_compiler_pass", False) for entry in evidence.values()
            ),
            "total": len(truth),
        },
        "emitted_application_functions": sum(
            entry["emitted"] for entry in evidence.values()
        ),
        "evidence": evidence,
    }
    atomic_json(output.parent / "accuracy.json", result)
    return {key: value for key, value in result.items() if key != "evidence"}


def backend_identity(name: str) -> Dict:
    """Instantiate only the backends selected for this comparison."""
    if name == "ghidra":
        from clawmark.backends.ghidra import GhidraBackend

        backend = GhidraBackend()
    elif name == "binaryninja":
        from clawmark.backends.binaryninja import BinaryNinjaBackend

        backend = BinaryNinjaBackend()
    else:
        from clawmark.backends.radare2 import RadareAnalyzer

        backend = RadareAnalyzer()
    try:
        return backend.identity()
    finally:
        backend.close()


def benchmark_pair(
    case: Dict,
    root: Path,
    trial: int,
    order: Tuple[str, str],
    timeout: int,
    environment: Dict[str, str],
    results: List[Dict],
    report_path: Path,
    report: Dict,
):
    for backend in order:
        directory = root / f"{case['label']}-{trial}-{backend}"
        directory.mkdir()
        output, cache = directory / "project", directory / "cache"
        cold_hash = None
        for mode in ("cold", "resume"):
            command = [
                sys.executable,
                "-m",
                "clawmark",
                "reconstruct",
                case["binary"],
                "-o",
                str(output),
                "--cache-dir",
                str(cache),
                "--repair",
                "off",
                "--no-rename",
                "--max-llm-calls",
                "0",
                "--min-function-size",
                "0",
                "--backend",
                backend,
            ]
            if backend == "radare2":
                command.extend(["--decompiler", "pdg"])
            if mode == "resume":
                command.append("--resume")
            print(
                json.dumps(
                    {
                        "starting": case["label"],
                        "trial": trial,
                        "backend": backend,
                        "mode": mode,
                    }
                ),
                flush=True,
            )
            started = time.monotonic()
            log_path = directory / f"{mode}.log"
            with log_path.open("w") as log:
                process = subprocess.Popen(
                    command,
                    stdout=log,
                    stderr=log,
                    env=environment,
                    start_new_session=True,
                )
                try:
                    exit_code = process.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    terminate_owned_tree(process)
                    exit_code = None
            row = {
                "case": case["label"],
                "category": case["category"],
                "binary": case["binary"],
                "backend": backend,
                "trial": trial,
                "mode": mode,
                "seconds": round(time.monotonic() - started, 3),
                "exit_code": exit_code,
                "timeout_seconds": timeout,
                "output": str(output),
                "log": str(log_path),
            }
            for filename, key in (
                ("MANIFEST.json", "manifest"),
                ("RECONSTRUCTION_METRICS.json", "metrics"),
            ):
                path = output / filename
                if path.exists():
                    value = json.loads(path.read_text())
                    if key == "manifest":
                        row["coverage"] = value.get("coverage")
                        row["validation"] = value.get("validation")
                        row["quality"] = value.get("quality", {}).get("summary")
                        row["backend_identity"] = value.get("backend")
                        row["source_hash"] = fingerprint(value.get("source_hashes"))
                    else:
                        row[key] = value
                        if value["attempts"] != 0:
                            raise RuntimeError(
                                "Comparison unexpectedly requested model work"
                            )
            if row.get("source_hash"):
                if mode == "cold":
                    cold_hash = row["source_hash"]
                else:
                    row["unchanged_source"] = row["source_hash"] == cold_hash
            if mode == "cold" and case.get("oracle") and row.get("coverage"):
                if case["category"] == "cross-fixture":
                    from benchmarks.benchmark_fidelity import score_cross

                    row["accuracy"] = score_cross(output, case["oracle"])
                else:
                    row["accuracy"] = score_accuracy(output, cache, case["oracle"])
            results.append(row)
            atomic_json(report_path, report)
            print(
                json.dumps(
                    {
                        key: value
                        for key, value in row.items()
                        if key not in ("metrics", "backend_identity", "accuracy")
                    }
                ),
                flush=True,
            )
            if exit_code is None:
                # A resume following a timeout would be a continuation of cold
                # extraction, not a cache-hit timing. Keep it out of this table.
                break


def run(args):
    from dotenv import load_dotenv

    load_dotenv(REPOSITORY / ".env")
    if len(set(args.backends)) != 2:
        raise ValueError("Select two distinct backends")
    root = Path(tempfile.mkdtemp(prefix="clawmark-backend-comparison-"))
    report_path = Path(args.report).resolve()
    environment = dict(
        os.environ,
        RECONSTRUCTION_DEEP_ANALYSIS="false",
        MIN_FUNCTION_SIZE="0",
        MAX_LLM_CALLS="0",
        LLM_WORKERS="1",
        ANALYSIS_TIMEOUT="60",
        GHIDRA_ANALYSIS_TIMEOUT=str(args.analysis_timeout),
        GHIDRA_DECOMPILE_TIMEOUT=str(args.decompile_timeout),
        GHIDRA_ANALYSIS_OPTIONS="{}",
        BINARYNINJA_ANALYSIS_TIMEOUT=str(args.analysis_timeout),
        BINARYNINJA_DECOMPILE_TIMEOUT=str(args.decompile_timeout),
        BINARYNINJA_ANALYSIS_OPTIONS="{}",
    )
    # Toolchain paths must be configured explicitly by the caller.
    for key, value in environment.items():
        if key.startswith(("GHIDRA_", "BINARYNINJA_")):
            os.environ[key] = value
    identity = {name: backend_identity(name) for name in args.backends}
    cases = build_fixtures(root / "fixtures") if not args.no_fixtures else []
    if args.cross_fixtures:
        from benchmarks.benchmark_fidelity import build_cross_fixtures

        cases.extend(
            {**case, "category": "cross-fixture"}
            for case in build_cross_fixtures(root / "cross-fixtures")
        )
    for path in args.binaries:
        binary = Path(path).resolve(strict=True)
        cases.append(
            {"label": binary.name, "binary": str(binary), "category": "corpus"}
        )
    if args.large_binary:
        binary = Path(args.large_binary).resolve(strict=True)
        cases.append(
            {"label": binary.name, "binary": str(binary), "category": "large-corpus"}
        )
    if len({case["label"] for case in cases}) != len(cases):
        raise ValueError("Case names must be unique")
    for case in cases:
        case["sha256"] = file_hash(case["binary"])
        case["size_bytes"] = Path(case["binary"]).stat().st_size
        case["file"] = checked_output(["file", "-b", case["binary"]]).strip()
    report = {
        "schema_version": 1,
        "root": str(root),
        "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "platform": platform.platform(),
        "python": platform.python_version(),
        "compiler": checked_output(["gcc", "--version"]).splitlines()[0],
        "validation_compiler": compiler_identity(find_clang()).splitlines()[0]
        if find_clang()
        else None,
        "backend_versions": identity,
        "implementation_hashes": implementation_hashes(),
        "measurement_hashes": {
            name: file_hash(str(REPOSITORY / name))
            for name in (
                "benchmarks/compare_backends.py",
                "benchmarks/fixtures/comparison_fixture.c",
                "benchmarks/benchmark_fidelity.py",
                "benchmarks/fixtures/fidelity_fixture.c",
            )
        },
        "settings": {
            key: environment[key]
            for key in (
                "RECONSTRUCTION_DEEP_ANALYSIS",
                "ANALYSIS_TIMEOUT",
                "GHIDRA_ANALYSIS_TIMEOUT",
                "GHIDRA_DECOMPILE_TIMEOUT",
                "GHIDRA_ANALYSIS_OPTIONS",
                "BINARYNINJA_ANALYSIS_TIMEOUT",
                "BINARYNINJA_DECOMPILE_TIMEOUT",
                "BINARYNINJA_ANALYSIS_OPTIONS",
                "MAX_LLM_CALLS",
            )
        },
        "trials": args.trials,
        "cases": cases,
        "results": [],
    }
    atomic_json(report_path, report)
    print(json.dumps({"root": str(root), "report": str(report_path)}), flush=True)
    for trial in range(1, args.trials + 1):
        for index, case in enumerate(cases):
            if trial > 1 and case["category"] in ("source-oracle", "cross-fixture"):
                continue
            if implementation_hashes() != report["implementation_hashes"]:
                raise RuntimeError("Implementation changed during comparison")
            order = tuple(
                args.backends if (trial + index) % 2 else reversed(args.backends)
            )
            timeout = (
                args.large_timeout
                if case["category"] == "large-corpus"
                else args.timeout
            )
            benchmark_pair(
                case,
                root,
                trial,
                order,
                timeout,
                environment,
                report["results"],
                report_path,
                report,
            )
    if implementation_hashes() != report["implementation_hashes"]:
        raise RuntimeError("Implementation changed during comparison")
    report["completed_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    atomic_json(report_path, report)
    print(
        json.dumps(
            {
                "completed": str(report_path),
                "runs": len(report["results"]),
                "outcomes": dict(
                    Counter(str(row["exit_code"]) for row in report["results"])
                ),
            }
        ),
        flush=True,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", nargs="*")
    parser.add_argument(
        "--backends", nargs=2, choices=BACKENDS, default=["radare2", "ghidra"]
    )
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--timeout", type=int, default=480)
    parser.add_argument("--large-binary")
    parser.add_argument("--large-timeout", type=int, default=600)
    parser.add_argument("--no-fixtures", action="store_true")
    parser.add_argument("--cross-fixtures", action="store_true")
    parser.add_argument("--analysis-timeout", type=int, default=300)
    parser.add_argument("--decompile-timeout", type=int, default=60)
    parser.add_argument(
        "--report", default=".clawmark-cache/benchmarks/backend-comparison.json"
    )
    arguments = parser.parse_args()
    if (
        min(
            arguments.trials,
            arguments.timeout,
            arguments.large_timeout,
            arguments.analysis_timeout,
            arguments.decompile_timeout,
        )
        < 1
    ):
        parser.error("Trial counts and timeouts must be positive")
    run(arguments)
