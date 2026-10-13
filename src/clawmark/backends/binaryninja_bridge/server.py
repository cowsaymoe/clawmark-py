"""Authenticated, serialized static extraction inside the Binary Ninja GUI."""

import atexit
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import os
from pathlib import Path
import platform
import secrets
import threading
import time
from typing import Dict

from . import extract
from .errors import (
    BackendProtocolError,
    Cancelled,
    InvalidSettings,
    ResourceLimit,
    UnsupportedOperation,
    UnsupportedTarget,
    failure_details,
)
from .protocol import (
    INPUT_POLICY,
    MAX_MESSAGE,
    PAGE_SIZE,
    SCHEMA,
    SUPPORTED_MAJOR,
    atomic_json,
    runtime_hash,
    user_directory,
    verify_input_copy,
)


LOG = logging.getLogger("clawmark.binaryninja")
_server = None
_LOADED_HASH = runtime_hash()


def analysis_settings(settings, view=None) -> Dict:
    """Record native defaults too: GUI preferences can change analysis results."""
    return {
        key: json.loads(settings.get_json(key, view))
        for key in sorted(settings.keys())
        if key.startswith("analysis.")
    }


def validate_options(settings, options: Dict) -> None:
    if not isinstance(options, dict):
        raise InvalidSettings("Binary Ninja analysis options must be an object")
    types = {"boolean": bool, "number": int, "string": str}
    for key, value in options.items():
        if (
            not isinstance(key, str)
            or not key.startswith("analysis.")
            or not settings.contains(key)
        ):
            raise InvalidSettings(f"Unknown Binary Ninja analysis setting: {key}")
        expected = types.get(settings.query_property_string(key, "type"))
        if expected is None or type(value) is not expected:
            raise InvalidSettings(f"Invalid value type for Binary Ninja setting: {key}")
        choices = settings.query_property_string_list(key, "enum")
        if choices and value not in choices:
            raise InvalidSettings(f"Invalid choice for Binary Ninja setting: {key}")


class Session:
    def __init__(self):
        self.lock = threading.Lock()
        self.view = None
        self.key = None
        self.facts = {}
        self.cancelled = threading.Event()
        self.last_access = time.monotonic()

    def identity(self) -> Dict:
        import binaryninja as bn

        if not bn.core_ui_enabled():
            raise RuntimeError(
                "ClawMark's Personal-edition bridge requires the Binary Ninja GUI"
            )
        version = bn.core_version()
        if int(version.split(".", 1)[0]) != SUPPORTED_MAJOR:
            raise InvalidSettings(
                "This bridge supports Binary Ninja 6.x; update ClawMark for another major version"
            )
        return {
            "backend": "binaryninja",
            "version": version,
            "bridge_schema": SCHEMA,
            "extractor_sha256": _LOADED_HASH,
            "host_platform": platform.system(),
            "python": platform.python_version(),
            "source_format": "Pseudo C",
            "evidence_schema": 1,
            "native_policy": "isolated-static-view-v1",
            "input_policy": INPUT_POLICY,
            "analysis_defaults": analysis_settings(bn.Settings()),
        }

    def cancel(self) -> None:
        self.cancelled.set()
        if self.view is not None:
            self.view.abort_analysis()

    def close(self) -> None:
        if self.view is not None:
            self.view.file.close()
        self.view = None
        self.key = None
        self.facts = {}

    def open(self, request: Dict) -> Dict:
        import binaryninja as bn

        if self.key is not None:
            raise RuntimeError(
                "Binary Ninja bridge is busy with another ClawMark session"
            )
        settings = bn.Settings()
        validate_options(settings, request["options"])
        current = self.identity()
        for key in ("version", "analysis_defaults", "native_policy", "input_policy"):
            if request["native_identity"].get(key) != current[key]:
                raise ValueError(
                    "Binary Ninja version or settings changed; start a new invocation"
                )
        directory = Path(request["directory"]).resolve(strict=True)
        source = Path(request["source"]).resolve(strict=True)
        verification = request["input_verification"]
        if (
            source.parent != directory
            or verification.get("sha256") != request["sha256"]
        ):
            raise ValueError("Staged binary path or SHA-256 does not match the request")
        verify_input_copy(
            source, verification, request["verification_timeout"], self.cancelled.is_set
        )
        self.key = request["session"]
        database = directory / "analysis.bndb"
        identity = {
            "sha256": request["sha256"],
            "native_identity": request["native_identity"],
            "input_verification": verification,
        }
        record = directory / "analysis.json"
        reusable = (
            database.is_file()
            and record.is_file()
            and json.loads(record.read_text()) == identity
        )
        started = time.monotonic()
        try:
            self.view = bn.load(
                str(database if reusable else source),
                update_analysis=False,
                options=request["options"],
            )
            if (
                self.view is None
                or self.view.arch is None
                or self.view.platform is None
            ):
                raise UnsupportedTarget(
                    "Binary Ninja could not identify the binary architecture/platform"
                )
            if self.cancelled.is_set():
                raise TimeoutError("Binary Ninja import exceeded its deadline")
            effective = analysis_settings(settings, self.view)
            if any(
                effective.get(key) != value for key, value in request["options"].items()
            ):
                raise InvalidSettings(
                    "Binary Ninja did not apply the requested analysis settings"
                )
            self.view.update_analysis_and_wait()
            if self.cancelled.is_set():
                raise TimeoutError("Binary Ninja analysis exceeded its deadline")
            analysis_seconds = time.monotonic() - started
            verify_input_copy(
                source,
                verification,
                request["verification_timeout"],
                self.cancelled.is_set,
            )
            if not reusable:
                if not self.view.create_database(str(database)):
                    raise RuntimeError(
                        "Unable to save the owned Binary Ninja analysis database"
                    )
                atomic_json(record, identity)
            self.facts = extract.metadata(self.view)
            if self.cancelled.is_set():
                raise TimeoutError(
                    "Binary Ninja metadata extraction exceeded its deadline"
                )
            atomic_json(directory / "native-metadata.json", self.facts)
            return {
                "session": self.key,
                "sha256": request["sha256"],
                "input_verification": verification,
                "binary_info": self.facts["binary_info"],
                "counts": {
                    key: len(value)
                    for key, value in self.facts.items()
                    if key != "binary_info"
                },
                "native_cache_hit": reusable,
                "analysis_seconds": analysis_seconds,
                "effective_analysis_settings": effective,
            }
        except BaseException:
            self.close()
            raise

    def execute(self, request: Dict):
        operation = request["operation"]
        if operation == "identity":
            return self.identity()
        if operation == "cancel":
            if self.key is not None and request.get("session") == self.key:
                self.cancel()
                if self.lock.acquire(blocking=False):
                    try:
                        self.close()
                    finally:
                        self.lock.release()
            return True
        if not self.lock.acquire(blocking=False):
            raise RuntimeError("Binary Ninja bridge has a native request in progress")
        timer = None
        try:
            if operation != "open" and (
                self.key is None or request.get("session") != self.key
            ):
                raise BackendProtocolError(
                    "Unknown or expired Binary Ninja session", code="session_expired"
                )
            if self.cancelled.is_set() and operation not in ("open", "close"):
                raise Cancelled(
                    "Binary Ninja session was cancelled; resume with a new session"
                )
            seconds = request.get("seconds", 60)
            if type(seconds) not in (int, float) or not 0 < seconds <= 86400:
                raise ValueError(
                    "Request deadline must be positive and at most one day"
                )
            self.last_access = time.monotonic()
            # A second client must not arm a timer against an existing owner.
            if operation == "open" and self.key is not None:
                raise RuntimeError(
                    "Binary Ninja bridge is busy with another ClawMark session"
                )
            if operation == "open":
                self.cancelled.clear()
            timer = threading.Timer(seconds, self.cancel)
            timer.daemon = True
            timer.start()
            if operation == "open":
                result = self.open(request)
            elif operation == "facts":
                field = request["field"]
                if field not in self.facts or field == "binary_info":
                    raise ValueError("Unknown metadata collection")
                values = self.facts[field]
                if isinstance(values, dict):
                    values = list(values.items())
                offset, limit = (
                    request.get("offset", 0),
                    request.get("limit", PAGE_SIZE),
                )
                if (
                    type(offset) is not int
                    or type(limit) is not int
                    or offset < 0
                    or not 0 < limit <= PAGE_SIZE
                ):
                    raise ValueError("Invalid metadata page")
                page = values[offset : offset + limit]
                result = {
                    "items": page,
                    "total": len(values),
                    "next": offset + len(page)
                    if offset + len(page) < len(values)
                    else None,
                }
            elif operation == "decompile":
                result = extract.decompile(
                    self.view,
                    int(request["address"], 0),
                    request.get("normalized", False),
                )
            elif operation == "read_bytes":
                size = request["size"]
                if type(size) is not int or not 0 < size <= 65536:
                    raise ValueError(
                        "Data-object read must be between 1 and 65536 bytes"
                    )
                raw = self.view.read(int(request["address"], 0), size)
                if len(raw) != size:
                    raise ValueError("Incomplete static memory read")
                result = raw.hex()
            elif operation == "close":
                self.close()
                result = True
            else:
                raise UnsupportedOperation("Unknown bridge operation")
            if self.cancelled.is_set() and operation != "close":
                self.close()
                raise TimeoutError(
                    "Native request exceeded its deadline; completed facts remain cached"
                )
            return result
        finally:
            if timer is not None:
                timer.cancel()
            self.last_access = time.monotonic()
            self.lock.release()


class BridgeServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        self.token = secrets.token_urlsafe(32)
        self.session = Session()
        super().__init__(("127.0.0.1", 0), Handler)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Never log HTTP headers or connection credentials.
        pass

    def do_POST(self):
        if self.path != "/clawmark":
            self.send_error(404)
            return
        expected = "Bearer " + self.server.token
        if not hmac.compare_digest(self.headers.get("Authorization", ""), expected):
            self.send_error(401)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if not 0 < length <= MAX_MESSAGE:
            self.send_error(413)
            return
        self.connection.settimeout(30)
        packet = None
        try:
            packet = json.loads(self.rfile.read(length))
            if (
                not isinstance(packet, dict)
                or "id" not in packet
                or "operation" not in packet
            ):
                raise ValueError("Malformed bridge request")
            response = {
                "id": packet["id"],
                "result": self.server.session.execute(packet),
            }
        except Exception as error:
            LOG.exception("Static extraction request failed")
            response = {
                "id": packet.get("id") if isinstance(packet, dict) else None,
                "error": f"{type(error).__name__}: {error}",
                "failure": failure_details(error),
            }
        data = json.dumps(response, ensure_ascii=False).encode("utf-8")
        if len(data) > MAX_MESSAGE:
            data = json.dumps(
                {
                    "id": response["id"],
                    "error": "Native response exceeds the 128 MiB protocol limit",
                    "failure": failure_details(ResourceLimit("Response too large")),
                }
            ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except (ConnectionError, OSError):
            if isinstance(packet, dict):
                self.server.session.execute(
                    {"operation": "cancel", "session": packet.get("session")}
                )


def start() -> None:
    global _server
    if _server is not None:
        return
    import binaryninja as bn

    if not bn.core_ui_enabled():
        return
    directory = user_directory()
    directory.mkdir(parents=True, exist_ok=True)
    handler = logging.FileHandler(directory / "bridge.log", encoding="utf-8")
    LOG.addHandler(handler)
    LOG.setLevel(logging.INFO)
    _server = BridgeServer()
    atomic_json(
        directory / "connection.json",
        {
            "schema": SCHEMA,
            "port": _server.server_port,
            "token": _server.token,
            "pid": os.getpid(),
        },
    )
    threading.Thread(
        target=_server.serve_forever, name="ClawMark bridge", daemon=True
    ).start()

    def expire_idle():
        while _server is not None:
            time.sleep(30)
            session = _server.session
            if (
                session.key
                and time.monotonic() - session.last_access > 300
                and session.lock.acquire(blocking=False)
            ):
                try:
                    session.close()
                finally:
                    session.lock.release()

    threading.Thread(
        target=expire_idle, name="ClawMark session expiry", daemon=True
    ).start()
    atexit.register(_server.server_close)
    bn.log_info("ClawMark static extraction bridge is ready")
