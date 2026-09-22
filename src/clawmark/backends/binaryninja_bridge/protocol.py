"""Small, versioned protocol shared by the GUI plugin and the relay."""

import hashlib
import json
import os
from pathlib import Path
import tempfile
from typing import Dict


SCHEMA = 1
MAX_MESSAGE = 128 * 1024 * 1024
PAGE_SIZE = 512
SUPPORTED_MAJOR = 6


def digest(path: Path) -> str:
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def runtime_hash() -> str:
    result = hashlib.sha256()
    for path in sorted(Path(__file__).parent.glob("*.py")):
        result.update(path.name.encode())
        result.update(path.read_bytes().replace(b"\r\n", b"\n"))
    return result.hexdigest()


def user_directory() -> Path:
    if os.name == "nt":
        return Path(os.environ["APPDATA"]) / "Binary Ninja" / "clawmark"
    if os.sys.platform == "darwin":
        return Path.home() / "Library/Application Support/Binary Ninja/clawmark"
    return Path.home() / ".binaryninja/clawmark"


def atomic_json(path: Path, value: Dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=path.name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(value, stream)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
