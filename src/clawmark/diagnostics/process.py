"""Bounded subprocess output, elapsed time, and owned-process cleanup."""

from dataclasses import dataclass
import os
import signal
import subprocess
import threading
import time
from typing import Dict, List, Optional

from clawmark.backends.errors import BackendError, Cancelled, MissingTool, ResourceLimit


OUTPUT_LIMIT = 256 * 1024
CLEANUP_SECONDS = 10


@dataclass
class CommandResult:
    returncode: int
    stdout: str
    stderr: str
    failure: Optional[BackendError] = None
    forced: bool = False


def run_command(
    command: List[str],
    seconds: float,
    *,
    input_text: str = "",
    env: Optional[Dict[str, str]] = None,
    graceful: bool = False,
) -> CommandResult:
    """No shell, no inherited stdin, capped pipes, and an owned process group.

    Diagnostic probe children handle SIGINT by closing their native sessions.
    If they cannot acknowledge cleanup in ten seconds, their owner kills the
    group and retains the temporary project rather than claiming clean teardown.
    """
    if seconds <= 0:
        raise ResourceLimit("Diagnostic work deadline exceeded; increase --timeout")
    try:
        process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            start_new_session=os.name == "posix",
            bufsize=0,
        )
    except FileNotFoundError:
        raise MissingTool("Configured executable was not found") from None
    overflow = threading.Event()
    buffers = [bytearray(), bytearray()]

    def read(stream, buffer):
        try:
            while chunk := stream.read(8192):
                available = OUTPUT_LIMIT - len(buffer)
                buffer.extend(chunk[:available])
                if len(chunk) > available:
                    overflow.set()
        except (OSError, ValueError):
            return

    threads = [
        threading.Thread(target=read, args=(stream, buffer), daemon=True)
        for stream, buffer in zip((process.stdout, process.stderr), buffers)
    ]
    for thread in threads:
        thread.start()
    failure = None
    forced = False
    expires = time.monotonic() + seconds
    try:
        # Only small, caller-owned configuration packets use stdin.
        process.stdin.write(input_text.encode("utf-8"))
        process.stdin.close()
        while process.poll() is None:
            if overflow.is_set():
                raise ResourceLimit("Diagnostic command exceeded its output limit")
            if time.monotonic() >= expires:
                raise ResourceLimit(
                    "Diagnostic work deadline exceeded; increase --timeout"
                )
            time.sleep(min(0.02, max(0, expires - time.monotonic())))
    except (KeyboardInterrupt, BackendError, BrokenPipeError) as error:
        failure = (
            Cancelled("Diagnostic operation interrupted")
            if isinstance(error, KeyboardInterrupt)
            else (
                error
                if isinstance(error, BackendError)
                else BackendError("Diagnostic child closed its input")
            )
        )
        if graceful and process.poll() is None:
            try:
                process.send_signal(
                    signal.SIGINT if os.name == "posix" else signal.SIGTERM
                )
                process.wait(timeout=CLEANUP_SECONDS)
            except (subprocess.TimeoutExpired, KeyboardInterrupt):
                forced = True
    finally:
        if process.poll() is None:
            forced = True
        # Always reap descendants in this invocation's group, including a native
        # decompiler left behind by a child that exited successfully.
        if os.name == "posix":
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        elif process.poll() is None:
            process.kill()
        process.wait(timeout=CLEANUP_SECONDS)
        for thread in threads:
            thread.join(timeout=1)
        for stream in (process.stdin, process.stdout, process.stderr):
            stream.close()
    if overflow.is_set() and failure is None:
        failure = ResourceLimit("Diagnostic command exceeded its output limit")
    return CommandResult(
        process.returncode,
        *(bytes(buffer).decode("utf-8", errors="replace") for buffer in buffers),
        failure,
        forced,
    )
