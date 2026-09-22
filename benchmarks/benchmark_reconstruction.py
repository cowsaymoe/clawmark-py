"""Static, zero-LLM corpus benchmark. Does not run samples or upload source."""

import argparse
import contextlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
from typing import Dict, List

from clawmark.backends.base import BACKENDS, DEFAULT_BACKEND
from clawmark.reconstruction.store import atomic_json


def benchmark(
    binaries: List[str],
    report_path: str,
    backend: str = DEFAULT_BACKEND,
    timeout: int = 180,
) -> List[Dict]:
    results = []
    report = Path(report_path).resolve()
    report.parent.mkdir(parents=True, exist_ok=True)
    for binary in binaries:
        source = Path(binary).resolve(strict=True)
        root = Path(tempfile.mkdtemp(prefix=f"clawmark-benchmark-{backend}-"))
        output, cache = root / "project", root / "cache"
        for mode in ("cold", "resume"):
            command = [
                sys.executable,
                "-m",
                "clawmark",
                "reconstruct",
                str(source),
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
            started = time.monotonic()
            with (root / f"{mode}.log").open("w") as log:
                process = subprocess.Popen(
                    command, stdout=log, stderr=log, start_new_session=True
                )
                try:
                    code = process.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
                    code = None
            result = {
                "binary": binary,
                "backend": backend,
                "mode": mode,
                "seconds": round(time.monotonic() - started, 3),
                "exit_code": code,
                "output": str(output),
                "log": str(root / f"{mode}.log"),
            }
            for filename, field in (
                ("MANIFEST.json", "manifest"),
                ("RECONSTRUCTION_METRICS.json", "metrics"),
            ):
                path = output / filename
                if path.exists():
                    result[field] = json.loads(path.read_text(encoding="utf-8"))
            results.append(result)
            atomic_json(report, results)
            summary = {
                key: value
                for key, value in result.items()
                if key not in ("manifest", "metrics")
            }
            summary["coverage"] = result.get("manifest", {}).get("coverage")
            print(json.dumps(summary), flush=True)
    return results


def benchmark_synthetic(counts: List[int], report_path: str) -> List[Dict]:
    """Exercise orchestration with a connected graph and one oversized body.

    Uses the offline backend fixture, not a decompiler throughput simulation.
    Compiler validation, filesystem publication, and caching are real. Run this
    separately from native benchmarks because process peak RSS is cumulative.
    """
    from clawmark.reconstruction.writer import Reconstructor
    from tests.support import FakeBackend

    results = []
    for count in counts:
        root = Path(tempfile.mkdtemp(prefix="clawmark-benchmark-synthetic-"))
        binary, output, cache = root / "fixture.bin", root / "project", root / "cache"
        binary.write_text(f"Synthetic graph with {count} functions", encoding="utf-8")
        codes = {}
        for index in range(count):
            name = "main" if index == 0 else f"fcn.{4096 + index * 32:08x}"
            result = (
                f"fcn.{4096 + (index + 1) * 32:08x}()" if index + 1 < count else "0"
            )
            padding = "/* intact oversized body */\n" * 12000 if index == 0 else ""
            codes[hex(4096 + index * 32)] = (
                f"int {name}(void) {{\n{padding} return {result};\n}}"
            )
        backend = FakeBackend(codes)
        names = [entry["name"] for entry in backend.get_functions_list()]
        graph = {name: [names[index + 1]] for index, name in enumerate(names[:-1])}
        backend.get_call_graph = lambda functions: graph
        for mode in ("cold", "resume"):
            started = time.monotonic()
            with (
                (root / f"{mode}.log").open("w") as log,
                contextlib.redirect_stdout(log),
            ):
                success = Reconstructor(backend, None).run(
                    str(binary),
                    str(output),
                    cache_dir=str(cache),
                    resume=mode == "resume",
                    no_rewrite=True,
                    max_llm_calls=0,
                )
            row = {
                "binary": "synthetic",
                "functions": count,
                "mode": mode,
                "seconds": round(time.monotonic() - started, 3),
                "exit_code": 0 if success else 1,
                "output": str(output),
                "oversized_body_bytes": len(codes["0x1000"].encode("utf-8")),
                "manifest": json.loads((output / "MANIFEST.json").read_text()),
                "metrics": json.loads(
                    (output / "RECONSTRUCTION_METRICS.json").read_text()
                ),
            }
            results.append(row)
            atomic_json(Path(report_path), results)
            print(
                json.dumps(
                    {
                        key: value
                        for key, value in row.items()
                        if key not in ("manifest", "metrics")
                    }
                ),
                flush=True,
            )
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", nargs="*")
    parser.add_argument("--report", default=".clawmark-cache/benchmarks/latest.json")
    parser.add_argument(
        "--backend",
        choices=BACKENDS,
        default=DEFAULT_BACKEND,
        help=f"Static analysis backend (default: {DEFAULT_BACKEND})",
    )
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument(
        "--synthetic-functions",
        type=int,
        nargs="+",
        help="Measure the offline fixture at these function counts instead of binaries",
    )
    args = parser.parse_args()
    if args.timeout < 1:
        parser.error("timeout must be positive")
    if args.synthetic_functions:
        if args.binaries or min(args.synthetic_functions) < 1:
            parser.error(
                "Synthetic counts must be positive and cannot be combined with binaries"
            )
        benchmark_synthetic(args.synthetic_functions, args.report)
    elif args.binaries:
        benchmark(args.binaries, args.report, args.backend, args.timeout)
    else:
        parser.error("Supply binaries or --synthetic-functions")
