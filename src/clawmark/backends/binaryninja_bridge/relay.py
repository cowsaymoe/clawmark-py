"""JSON-lines relay to the GUI's authenticated loopback HTTP endpoint.

Runs in ordinary host Python, including Windows Python launched from WSL.
It never imports Binary Ninja or includes credentials in responses.
"""

import json
import sys
import urllib.error
import urllib.request
from typing import Dict

from .protocol import MAX_MESSAGE, SCHEMA, user_directory
from .errors import BackendError, InvalidSettings, ResourceLimit, failure_details


def request(packet: Dict) -> Dict:
    connection = user_directory() / "connection.json"
    if not connection.is_file():
        raise RuntimeError(
            "Binary Ninja GUI bridge is unavailable. Run clawmark-binaryninja install, "
            "then open Binary Ninja; see docs/guides/BINARYNINJA.md"
        )
    config = json.loads(connection.read_text(encoding="utf-8"))
    if config.get("schema") != SCHEMA:
        raise InvalidSettings(
            "Bridge protocol mismatch; reinstall the plugin and restart the GUI"
        )
    port = config["port"]
    if type(port) is not int or not 0 < port < 65536:
        raise InvalidSettings("Invalid bridge connection descriptor")
    data = json.dumps(packet, ensure_ascii=False).encode("utf-8")
    if len(data) > MAX_MESSAGE:
        raise ResourceLimit("Bridge request exceeds the 128 MiB limit")
    message = urllib.request.Request(
        f"http://127.0.0.1:{port}/clawmark",
        data=data,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {config['token']}",
        },
    )
    # Environment HTTP proxies must not receive the local session token.
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with client.open(
            message, timeout=float(packet.get("seconds", 60)) + 10
        ) as stream:
            raw = stream.read(MAX_MESSAGE + 1)
    except urllib.error.HTTPError as error:
        status = error.code
        error.close()
        if status == 413:
            raise ResourceLimit(
                "GUI bridge rejected oversized request (HTTP 413)"
            ) from None
        if status == 401:
            raise InvalidSettings(
                "GUI bridge authentication failed (HTTP 401); restart the GUI bridge",
                code="bridge_authentication",
            ) from None
        raise BackendError(f"GUI bridge rejected request (HTTP {status})") from None
    except urllib.error.URLError as error:
        if isinstance(error.reason, TimeoutError):
            raise ResourceLimit("GUI bridge request exceeded its deadline") from None
        raise BackendError(
            "Cannot reach the Binary Ninja GUI bridge; open or restart Binary Ninja",
            code="bridge_unavailable",
        ) from None
    except TimeoutError:
        raise ResourceLimit("GUI bridge request exceeded its deadline") from None
    except OSError:
        raise BackendError(
            "Cannot reach the Binary Ninja GUI bridge; open or restart Binary Ninja"
        ) from None
    if len(raw) > MAX_MESSAGE:
        raise ResourceLimit("Bridge response exceeds the 128 MiB limit")
    response = json.loads(raw)
    if not isinstance(response, dict) or response.get("id") != packet["id"]:
        raise ValueError("GUI bridge response lost request synchronization")
    return response


def main() -> None:
    sys.stdin.reconfigure(encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8")
    session = None
    try:
        for line in sys.stdin:
            packet = None
            try:
                if len(line.encode("utf-8")) > MAX_MESSAGE:
                    raise ValueError("Bridge request exceeds the 128 MiB limit")
                packet = json.loads(line)
                if not isinstance(packet, dict):
                    raise ValueError("Expected a bridge request object")
                if packet["operation"] == "open":
                    # Track ownership even if the open response is lost. The
                    # server ignores cancellation for another client's session.
                    session = packet["session"]
                response = request(packet)
                if packet["operation"] == "open" and "result" in response:
                    session = response["result"]["session"]
                if packet["operation"] == "close" and "result" in response:
                    session = None
            except Exception as error:
                response = {
                    "id": packet.get("id") if isinstance(packet, dict) else None,
                    "error": str(error),
                    "transport_error": True,
                    "failure": failure_details(error),
                }
            print(json.dumps(response, ensure_ascii=False), flush=True)
    finally:
        if session:
            try:
                request(
                    {
                        "id": "disconnect",
                        "operation": "cancel",
                        "session": session,
                        "seconds": 2,
                    }
                )
            except (OSError, ValueError, RuntimeError):
                pass
