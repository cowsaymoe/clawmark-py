"""Check source-fixture sensitivity to two native backend settings.

This is an accuracy probe, not a paired timing benchmark. It enables required
casts in isolated radare2 sessions and Decompiler Parameter ID in separate
Ghidra projects, without changing ClawMark's production backend settings.
"""

import argparse
from contextlib import redirect_stderr, redirect_stdout
import json
import os
from pathlib import Path
import tempfile
from typing import Dict

from benchmarks.compare_backends import (
    build_fixtures,
    implementation_hashes,
    score_accuracy,
)
from clawmark.backends.ghidra import GhidraBackend
from clawmark.backends.radare2 import RadareAnalyzer
from clawmark.reconstruction.store import atomic_json
from clawmark.reconstruction.writer import Reconstructor


class RadareWithCasts(RadareAnalyzer):
    def identity(self) -> Dict:
        return {**super().identity(), "decompiler_options": {"r2ghidra.casts": True}}

    def open_binary(self, file_path: str, deep: bool = False) -> bool:
        if not super().open_binary(file_path, deep):
            return False
        self.r2.cmd("e r2ghidra.casts=true")
        if self.r2.cmd("e r2ghidra.casts").strip() != "true":
            raise RuntimeError("The installed pdg plugin did not enable casts")
        return True


def run(report_path: Path) -> None:
    root = Path(tempfile.mkdtemp(prefix="clawmark-option-probe-"))
    os.environ.update(
        RECONSTRUCTION_DEEP_ANALYSIS="false",
        ANALYSIS_TIMEOUT="60",
        GHIDRA_ANALYSIS_TIMEOUT="300",
        GHIDRA_DECOMPILE_TIMEOUT="60",
    )
    report = {
        "root": str(root),
        "implementation_hashes": implementation_hashes(),
        "scope": "Accuracy only; in-process invocations are not corpus timing trials",
        "cases": build_fixtures(root / "fixtures"),
        "results": [],
    }
    atomic_json(report_path, report)
    print(json.dumps({"root": str(root), "report": str(report_path)}), flush=True)
    for case in report["cases"]:
        for name in ("radare2-casts", "ghidra-parameter-id"):
            if implementation_hashes() != report["implementation_hashes"]:
                raise RuntimeError("Implementation changed during the option probe")
            directory = root / f"{case['label']}-{name}"
            directory.mkdir()
            output, cache = directory / "project", directory / "cache"
            os.environ["GHIDRA_ANALYSIS_OPTIONS"] = json.dumps(
                {"Decompiler Parameter ID": True}
            )
            backend = (
                RadareWithCasts()
                if name == "radare2-casts"
                else GhidraBackend(str(cache))
            )
            print(json.dumps({"starting": case["label"], "option": name}), flush=True)
            with (directory / "run.log").open("w") as log:
                with redirect_stdout(log), redirect_stderr(log):
                    complete = Reconstructor(backend, None).run(
                        case["binary"],
                        str(output),
                        decompiler="pdg" if name == "radare2-casts" else "auto",
                        no_rename=True,
                        no_rewrite=True,
                        min_function_size=0,
                        cache_dir=str(cache),
                        max_llm_calls=0,
                    )
            metrics = json.loads((output / "RECONSTRUCTION_METRICS.json").read_text())
            if metrics["attempts"] != 0:
                raise RuntimeError("Option probe unexpectedly requested model work")
            row = {
                "case": case["label"],
                "option": name,
                "identity": backend.identity(),
                "output": str(output),
                "local_gate_complete": complete,
                "accuracy": score_accuracy(output, cache, case["oracle"]),
            }
            report["results"].append(row)
            atomic_json(report_path, report)
            print(json.dumps(row), flush=True)
    if implementation_hashes() != report["implementation_hashes"]:
        raise RuntimeError("Implementation changed during the option probe")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--report", default=".clawmark-cache/benchmarks/backend-options.json"
    )
    run(Path(parser.parse_args().report).resolve())
