"""Owned, verified static inputs shared by reconstruction and native workers.

The original path is provenance, never an import path after acquisition. Copies
are private to an operation; a digest is not a claim about historical analysis.
"""

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import stat
import tempfile
import time
from typing import BinaryIO, Callable, Dict, Iterator, Optional

from clawmark.backends.errors import BackendError, Cancelled
from clawmark.backends.settings import integer_setting


INPUT_POLICY = "verified-input-v1"
CHUNK_BYTES = 1024 * 1024


class InputChangedError(BackendError, ValueError):
    """A source changed while its private copy was being acquired."""

    default_code = "input_changed"


class InputCorruptError(BackendError, ValueError):
    """A retained copy no longer matches its committed identity."""

    default_code = "input_corrupt"


class InputCancelled(Cancelled):
    """The owner cancelled input acquisition or verification."""


def input_timeout() -> int:
    return integer_setting("ANALYSIS_TIMEOUT", 60)


def _deadline(seconds: Optional[float]) -> float:
    seconds = input_timeout() if seconds is None else seconds
    if seconds <= 0:
        raise ValueError("Input verification timeout must be positive")
    return time.monotonic() + seconds


def _check(expires: float, cancelled: Optional[Callable[[], bool]]) -> None:
    if cancelled is not None and cancelled():
        raise InputCancelled("Input verification cancelled")
    if time.monotonic() >= expires:
        raise TimeoutError("Input acquisition or verification exceeded its deadline")


def _signature(info: os.stat_result) -> tuple:
    return (
        info.st_dev,
        info.st_ino,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


@contextmanager
def _regular_file(path: Path) -> Iterator[BinaryIO]:
    # O_NONBLOCK also prevents a replaced source FIFO from blocking open().
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ValueError(f"Input must be a regular file: {path}")
        stream = os.fdopen(descriptor, "rb")
    except BaseException:
        os.close(descriptor)
        raise
    with stream:
        yield stream


def _read_digest(
    stream: BinaryIO,
    size: int,
    expires: float,
    cancelled: Optional[Callable[[], bool]],
    destination: Optional[BinaryIO] = None,
) -> str:
    digest = hashlib.sha256()
    remaining = size
    while remaining:
        _check(expires, cancelled)
        chunk = stream.read(min(CHUNK_BYTES, remaining))
        if not chunk:
            raise InputChangedError(
                "Input was truncated during acquisition/verification"
            )
        remaining -= len(chunk)
        digest.update(chunk)
        if destination is not None:
            destination.write(chunk)
    _check(expires, cancelled)
    if stream.read(1):
        raise InputChangedError("Input grew during acquisition/verification")
    return digest.hexdigest()


def _verify(
    path: Path,
    record: Dict,
    expires: float,
    cancelled: Optional[Callable[[], bool]],
) -> None:
    if (
        record.get("schema_version") != 1
        or record.get("policy") != INPUT_POLICY
        or type(record.get("size_bytes")) is not int
        or record["size_bytes"] < 0
        or not isinstance(record.get("sha256"), str)
        or len(record["sha256"]) != 64
        or any(c not in "0123456789abcdef" for c in record["sha256"])
    ):
        raise InputCorruptError("Invalid input verification record")
    try:
        with _regular_file(path) as stream:
            before = os.fstat(stream.fileno())
            if before.st_size != record["size_bytes"]:
                raise InputCorruptError(
                    "Input snapshot size does not match its identity"
                )
            digest = _read_digest(stream, before.st_size, expires, cancelled)
            if (
                digest != record["sha256"]
                or _signature(before) != _signature(os.fstat(stream.fileno()))
                or _signature(before) != _signature(path.stat())
            ):
                raise InputCorruptError(
                    "Input snapshot digest or file identity changed"
                )
    except (OSError, ValueError) as error:
        if isinstance(error, (InputCorruptError, InputCancelled, TimeoutError)):
            raise
        raise InputCorruptError(f"Cannot verify input snapshot: {error}") from error


def verify_input(
    path: Path,
    record: Dict,
    *,
    timeout: Optional[float] = None,
    cancelled: Optional[Callable[[], bool]] = None,
) -> None:
    """Verify a retained copy, including at a native process boundary."""
    _verify(Path(path), record, _deadline(timeout), cancelled)


@dataclass(frozen=True)
class InputSnapshot:
    original_path: Path
    path: Path
    sha256: str
    size_bytes: int

    def verification_record(self) -> Dict:
        """Portable identity only; temporary paths never belong in reports."""
        return {
            "schema_version": 1,
            "policy": INPUT_POLICY,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
        }

    def verify(self) -> None:
        verify_input(self.path, self.verification_record())


@contextmanager
def input_snapshot(
    source: Path,
    *,
    timeout: Optional[float] = None,
    cancelled: Optional[Callable[[], bool]] = None,
    parent: Optional[Path] = None,
) -> Iterator[InputSnapshot]:
    """Copy, re-read the source, and verify the copy before exposing an identity.

    The bounded reads reject growth and truncation. Stat checks catch replacement
    and in-place writes, including changes to already-copied bytes. A second
    source digest also catches modifications on filesystems with coarse times.
    """
    expires = _deadline(timeout)
    original = Path(source).resolve(strict=True)
    with (
        _regular_file(original) as stream,
        tempfile.TemporaryDirectory(prefix="clawmark-input-", dir=parent) as root,
    ):
        before = os.fstat(stream.fileno())
        if _signature(before) != _signature(original.stat()):
            raise InputChangedError("Input was replaced before acquisition")
        copy = Path(root) / original.name
        with copy.open("xb") as destination:
            digest = _read_digest(
                stream, before.st_size, expires, cancelled, destination
            )
        stream.seek(0)
        source_digest = _read_digest(stream, before.st_size, expires, cancelled)
        try:
            unchanged = _signature(before) == _signature(
                os.fstat(stream.fileno())
            ) and _signature(before) == _signature(original.stat())
        except OSError as error:
            raise InputChangedError("Input disappeared during acquisition") from error
        if digest != source_digest or not unchanged:
            raise InputChangedError("Input changed during acquisition")
        copy.chmod(0o400)
        snapshot = InputSnapshot(original, copy, digest, before.st_size)
        _verify(copy, snapshot.verification_record(), expires, cancelled)
        yield snapshot
