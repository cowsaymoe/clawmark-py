"""Cross-target static fixtures. No fixture is executed or emulated."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from typing import Dict, List

from benchmarks.compare_backends import c_calls
from clawmark.reconstruction.store import atomic_json, file_hash
from clawmark.validation.target import find_clang


def llvm_tool(name: str, clang: str) -> str:
    configured = os.getenv("LLVM_BIN_DIR")
    candidates = [Path(configured) / name] if configured else []
    candidates.extend([Path(clang).resolve().parent / name, Path(clang).parent / name])
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    for candidate in (name, name + "-21", name + "-20", name + "-19", name + "-18"):
        found = shutil.which(candidate)
        if found:
            return found
    raise RuntimeError(f"Install {name} or set LLVM_BIN_DIR")


def output(command: List[str]) -> str:
    return subprocess.run(
        command, capture_output=True, text=True, check=True, timeout=60
    ).stdout


def build_cross_fixtures(root: Path) -> List[Dict]:
    clang = find_clang()
    if not clang:
        raise RuntimeError("Clang is required for cross-target fixtures")
    linker, nm, objdump, strip = [
        llvm_tool(name, clang)
        for name in ("ld.lld", "llvm-nm", "llvm-objdump", "llvm-strip")
    ]
    source = Path(__file__).resolve().parent / "fixtures/fidelity_fixture.c"
    root.mkdir(parents=True, exist_ok=True)
    cases = []
    for architecture, target in (
        ("arm32", "armv7-unknown-linux-gnueabi"),
        ("aarch64", "aarch64-unknown-linux-gnu"),
    ):
        for optimization in ("O0", "O2"):
            binary = root / f"{architecture}-{optimization}-symbols"
            command = [
                clang,
                "-target",
                target,
                "-std=gnu17",
                f"-{optimization}",
                "-ffreestanding",
                "-fno-builtin",
                "-fno-inline",
                "-fno-optimize-sibling-calls",
                "-fno-stack-protector",
                "-fno-pie",
                "-no-pie",
                "-nostdlib",
                f"--ld-path={linker}",
                "-Wl,-e,entry",
                "-Wl,--build-id=none",
                str(source),
                "-o",
                str(binary),
            ]
            output(command)
            symbols = {}
            for line in output([nm, "-S", "--defined-only", str(binary)]).splitlines():
                fields = line.split()
                if len(fields) == 4 and fields[2] in ("t", "T"):
                    symbols[int(fields[0], 16)] = fields[3]
            assembly = output([objdump, "-d", "--no-show-raw-insn", str(binary)])
            caller, edges = None, set()
            for line in assembly.splitlines():
                label = re.match(r"^([0-9a-f]+) <([^>]+)>:", line)
                if label:
                    caller = int(label[1], 16)
                call = re.search(r"\bbl\s+(?:0x)?([0-9a-f]+)\s+<", line)
                if call and caller in symbols and int(call[1], 16) in symbols:
                    edges.add((symbols[caller], symbols[int(call[1], 16)]))
            if len(symbols) != 8 or len(edges) != 7:
                raise RuntimeError(
                    f"Unexpected independent fixture oracle: {len(symbols)} entries, {len(edges)} calls"
                )
            oracle = {
                "functions": {hex(address): name for address, name in symbols.items()},
                "direct_edges": sorted(edges),
                "compile_command": command,
                "source_sha256": file_hash(str(source)),
                "disassembly": assembly,
            }
            oracle_path = root / f"{architecture}-{optimization}-oracle.json"
            atomic_json(oracle_path, oracle)
            stripped = root / f"{architecture}-{optimization}-stripped"
            shutil.copyfile(binary, stripped)
            output([strip, "--strip-all", str(stripped)])
            for variant in (binary, stripped):
                cases.append(
                    {
                        "binary": str(variant),
                        "label": variant.name,
                        "oracle": str(oracle_path),
                    }
                )
    return cases


def score_cross(output_dir: Path, oracle_path: str) -> Dict:
    oracle = json.loads(Path(oracle_path).read_text())
    manifest = json.loads((output_dir / "MANIFEST.json").read_text())
    truth = oracle["functions"]
    names = {
        entry["emitted_name"]: truth[entry["address"]]
        for entry in manifest["functions"]
        if entry["address"] in truth
    }
    edges, found = set(), set()
    for function in manifest["functions"]:
        if function["address"] not in truth or not function["source_file"]:
            continue
        original = truth[function["address"]]
        found.add(function["address"])
        lines = (output_dir / function["source_file"]).read_text().splitlines()
        code = "\n".join(lines[function["start_line"] - 1 : function["end_line"]])
        edges.update(
            (original, names[name]) for name, _ in c_calls(code) if name in names
        )
    expected = {tuple(edge) for edge in oracle["direct_edges"]}
    return {
        "expected_functions": len(truth),
        "emitted_functions": len(found),
        "expected_edges": len(expected),
        "resolved_edges": len(expected & edges),
        "missing_edges": sorted(expected - edges),
        "extra_edges": sorted(edges - expected),
        "quality": manifest.get("quality", {}).get("summary"),
        "coverage": manifest["coverage"],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--report", default=".clawmark-cache/benchmarks/cross-target-fidelity.json"
    )
    args = parser.parse_args()
    root = Path(tempfile.mkdtemp(prefix="clawmark-cross-fidelity-"))
    cases = build_cross_fixtures(root / "fixtures")
    from benchmarks.benchmark_reconstruction import benchmark

    rows = benchmark(
        [case["binary"] for case in cases], str(root / "timings.json"), timeout=300
    )
    oracle_by_path = {case["binary"]: case["oracle"] for case in cases}
    for row in rows:
        row["accuracy"] = score_cross(
            Path(row["output"]), oracle_by_path[row["binary"]]
        )
    atomic_json(Path(args.report), {"root": str(root), "cases": cases, "results": rows})
    print(json.dumps({"report": args.report, "runs": len(rows)}))
