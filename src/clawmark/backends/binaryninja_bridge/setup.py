"""Install only ClawMark's own plugin into the native GUI profile."""

import argparse
import json
from pathlib import Path
import shutil

from .protocol import SCHEMA, atomic_json, runtime_hash, user_directory
from .relay import request


def install() -> Path:
    directory = user_directory().parent / "plugins" / "clawmark_bridge"
    marker = directory / "clawmark-plugin.json"
    if directory.exists() and (
        not marker.is_file()
        or json.loads(marker.read_text()).get("owner") != "clawmark"
    ):
        raise ValueError(f"Refusing to replace an unrecognized plugin: {directory}")
    runtime = directory / "runtime"
    runtime.mkdir(parents=True, exist_ok=True)
    atomic_json(marker, {"schema": SCHEMA, "owner": "clawmark"})
    for source in Path(__file__).parent.glob("*.py"):
        shutil.copyfile(source, runtime / source.name)
    (directory / "__init__.py").write_text(
        '"""ClawMark static extraction bridge for the Binary Ninja GUI."""\n'
        "from .runtime.server import start\nstart()\n",
        encoding="utf-8",
    )
    return directory


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("install", "doctor"))
    action = parser.parse_args().action
    if action == "install":
        print(
            json.dumps(
                {
                    "installed": str(install()),
                    "next": "Open or restart Binary Ninja, then run clawmark-binaryninja doctor",
                }
            )
        )
    else:
        response = request({"id": "doctor", "operation": "identity", "seconds": 5})
        if "error" in response:
            raise RuntimeError(response["error"])
        if response["result"].get("extractor_sha256") != runtime_hash():
            raise RuntimeError(
                "The GUI loaded an outdated bridge; run clawmark-binaryninja install and restart Binary Ninja"
            )
        print(json.dumps(response["result"], indent=2))
