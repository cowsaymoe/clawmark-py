"""Install only ClawMark's own plugin into the native GUI profile."""

import argparse
import json
from pathlib import Path
import shutil

from .protocol import SCHEMA, atomic_json, runtime_hash, user_directory
from .relay import request
from .errors import InvalidSettings, MissingTool, failure_details, remote_error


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


def check_installation() -> dict:
    """Inspect owned files on the GUI host without contacting the GUI."""
    directory = user_directory().parent / "plugins" / "clawmark_bridge"
    marker = directory / "clawmark-plugin.json"
    if not marker.is_file():
        raise MissingTool("ClawMark's Binary Ninja GUI plugin is not installed")
    record = json.loads(marker.read_text(encoding="utf-8"))
    if record.get("owner") != "clawmark" or record.get("schema") != SCHEMA:
        raise InvalidSettings("The Binary Ninja plugin marker is incompatible")
    if runtime_hash(directory / "runtime") != runtime_hash():
        raise InvalidSettings(
            "The installed bridge is outdated; reinstall the plugin and restart the GUI"
        )
    return {"plugin": "installed", "runtime": "matches", "gui": "unverified"}


def check_bridge() -> dict:
    response = request({"id": "doctor", "operation": "identity", "seconds": 5})
    if "error" in response:
        raise remote_error(response)
    if response["result"].get("extractor_sha256") != runtime_hash():
        raise InvalidSettings(
            "The GUI loaded an outdated bridge; run clawmark-binaryninja install and restart Binary Ninja"
        )
    return response["result"]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("install", "doctor", "check"))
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
    elif action == "check":
        try:
            print(json.dumps({"result": check_installation()}))
        except Exception as error:
            print(json.dumps({"error": str(error), "failure": failure_details(error)}))
    else:
        print(json.dumps(check_bridge(), indent=2))
