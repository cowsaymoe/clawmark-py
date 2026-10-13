"""Small, versioned protocol shared by the GUI plugin and the relay."""

import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
from typing import Callable, Dict


SCHEMA = 1
MAX_MESSAGE = 128 * 1024 * 1024
PAGE_SIZE = 512
SUPPORTED_MAJOR = 6
# This runtime is copied into the GUI plugin and cannot import clawmark.inputs.
INPUT_POLICY = "verified-input-v1"


def digest(path: Path) -> str:
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def verify_input_copy(
    path: Path, record: Dict, seconds: int, cancelled: Callable[[], bool]
) -> None:
    """Bounded verification at the isolated GUI boundary, including cancellation."""
    if (
        not isinstance(record, dict)
        or record.get("schema_version") != 1
        or record.get("policy") != INPUT_POLICY
        or type(record.get("size_bytes")) is not int
        or record["size_bytes"] < 0
        or type(seconds) is not int
        or seconds < 1
    ):
        raise ValueError("Invalid Binary Ninja input verification record")
    expires = time.monotonic() + seconds
    result = hashlib.sha256()
    before = path.stat()
    if not path.is_file() or before.st_size != record["size_bytes"]:
        raise ValueError("Staged binary size does not match the request")
    with path.open("rb") as stream:
        remaining = before.st_size
        while remaining:
            if cancelled() or time.monotonic() >= expires:
                raise TimeoutError(
                    "Binary Ninja input verification cancelled or timed out"
                )
            chunk = stream.read(min(remaining, 1024 * 1024))
            if not chunk:
                raise ValueError("Staged binary was truncated")
            result.update(chunk)
            remaining -= len(chunk)
        if stream.read(1):
            raise ValueError("Staged binary grew during verification")
        after = os.fstat(stream.fileno())
    if cancelled() or time.monotonic() >= expires:
        raise TimeoutError("Binary Ninja input verification cancelled or timed out")

    def signature(info: os.stat_result) -> tuple:
        return (
            info.st_dev,
            info.st_ino,
            info.st_size,
            info.st_mtime_ns,
            info.st_ctime_ns,
        )

    if result.hexdigest() != record.get("sha256") or any(
        signature(before) != signature(info) for info in (after, path.stat())
    ):
        raise ValueError("Staged binary digest or file identity changed")


def runtime_hash(directory: Path = None) -> str:
    result = hashlib.sha256()
    for path in sorted((directory or Path(__file__).parent).glob("*.py")):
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
