"""Debug symbol files as a verified analysis input; bounded static reads.

A public PDB supplies function and global names, not types. Applying one flips
most recovered functions from a synthesized ``fcn.<address>`` placeholder to the
name the vendor compiled with, which is why a symbol file participates in cache
identity exactly like the binary itself.

Every parser here returns ``None`` for input it does not recognize. That means
"this file carries no usable symbol reference", never "this file is broken":
a stripped PE and an ELF are ordinary inputs. Conditions that contradict an
explicit request raise instead, because silently continuing would produce a
reconstruction the caller believes is symbolized when it is not.
"""

from contextlib import ExitStack, contextmanager
import hashlib
import os
import re
import struct
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass, replace
from pathlib import Path, PureWindowsPath
from typing import Callable, Dict, Iterator, List, Optional

from clawmark.inputs import InputChangedError, InputSnapshot, input_snapshot

SYMBOL_MODES = ("off", "local", "download")

DEFAULT_SYMBOL_SERVER = "https://msdl.microsoft.com/download/symbols"
SYMBOL_PROVENANCE_SCHEMA = 1

# A PDB is a few megabytes; the cap only stops a hostile or misconfigured server
# from filling the cache directory.
MAX_SYMBOL_FILE_BYTES = 512 * 1024 * 1024
DOWNLOAD_CHUNK_BYTES = 1024 * 1024
MAX_DEBUG_DIRECTORY_ENTRIES = 64
MAX_CODEVIEW_RECORD_BYTES = 4096
MAX_HEADER_BYTES = 64 * 1024

# The embedded name is a build path from the analyzed binary, so it is
# untrusted input that ends up in a cache path and a URL segment.
MAX_SYMBOL_NAME = 128
SYMBOL_NAME_PATTERN = re.compile(r"^[A-Za-z0-9._+-]+$")

IMAGE_DIRECTORY_ENTRY_DEBUG = 6
IMAGE_DEBUG_TYPE_CODEVIEW = 2
DEBUG_DIRECTORY_ENTRY_BYTES = 28

MSF_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"
PDB_INFO_STREAM = 1


@dataclass(frozen=True)
class CodeViewIdentity:
    """What a PE asks for, or what a PDB says it is."""

    name: str
    guid: str
    age: int

    def matches(self, other: "CodeViewIdentity") -> bool:
        """Compare on GUID alone; a PDB does not record its own file name.

        Age is a link-iteration counter, not part of the build identity, and it
        legitimately differs between a PE's CodeView record and the matching
        PDB's own info stream. Microsoft's public winlogon.pdb, fetched with the
        age the PE asks for, reports age 3 against the PE's 1 while carrying the
        same GUID. Requiring both would reject the correct file for that binary,
        so the GUID gates acceptance and the age difference is recorded instead.
        """
        return self.guid == other.guid

    def cache_key(self) -> str:
        return f"{self.guid}{self.age:X}"


@dataclass(frozen=True)
class SymbolFile:
    """A symbol file that was found and verified against the binary."""

    path: Path
    identity: CodeViewIdentity  # as the PE asks for it, which keys the server
    file_age: int  # the PDB's own age, which may differ; see matches()
    sha256: str
    origin: str  # "supplied" | "adjacent" | "cache" | "symbol_server"
    network_request: bool
    snapshot: Optional[InputSnapshot] = None


@dataclass(frozen=True)
class SymbolResolution:
    """What was asked for, what was applied, and why, for one binary."""

    source: str
    mode: str
    status: str
    detail: str
    requested: Optional[CodeViewIdentity]
    symbol_file: Optional[SymbolFile]

    def __post_init__(self):
        applied = self.status == "applied"
        if applied != (self.symbol_file is not None):
            raise ValueError("A symbol file is present exactly when status is applied")
        if self.status in ("not_found", "applied") and self.requested is None:
            raise ValueError(f"Status {self.status} requires a requested identity")


@dataclass(frozen=True)
class SymbolOptions:
    """Deferred lookup settings; resolution follows binary acquisition."""

    mode: str = "off"
    symbol_file: Optional[str] = None
    server: Optional[str] = None
    timeout: int = 60

    def __post_init__(self):
        if self.mode not in SYMBOL_MODES:
            raise ValueError(f"Symbol mode must be one of {', '.join(SYMBOL_MODES)}")
        if self.timeout < 1:
            raise ValueError("Symbol download timeout must be positive")


STATUSES = (
    "off",  # the caller asked for no symbol files
    "unsupported_format",  # not a PE; nothing to look up
    "absent",  # a PE that carries no usable CodeView record
    "not_found",  # identity known, no local file, no download requested
    "applied",
    "unsupported_backend",  # backend cannot consume a symbol file
)


def format_guid(raw: bytes) -> str:
    """Render a CodeView GUID in symbol-server field order.

    The first three fields are little-endian integers and the last eight bytes
    are used as stored. Both readers below share this so a mismatch can never be
    an encoding artifact.
    """
    first, second, third = struct.unpack_from("<IHH", raw, 0)
    return "%08X%04X%04X%s" % (first, second, third, raw[8:16].hex().upper())


def safe_symbol_name(embedded: str) -> str:
    """Reduce an embedded build path to one usable cache and URL segment."""
    name = PureWindowsPath(embedded.strip()).name
    if not name or len(name) > MAX_SYMBOL_NAME:
        raise ValueError("Symbol file name is empty or too long")
    if not SYMBOL_NAME_PATTERN.match(name) or not name.lower().endswith(".pdb"):
        raise ValueError(f"Unusable symbol file name: {embedded!r}")
    return name


def symbol_server_url(server: str, identity: CodeViewIdentity) -> str:
    """Build the symbol-server path for one CodeView identity."""
    if not server.startswith("https://"):
        raise ValueError("SYMBOL_SERVER_URL must be an https:// URL")
    name = safe_symbol_name(identity.name)
    return f"{server.rstrip('/')}/{name}/{identity.cache_key()}/{name}"


def _section_offset(header: bytes, pe: int, count: int, start: int, rva: int):
    """Map a relative virtual address to a file offset using the section table."""
    for index in range(count):
        entry = start + index * 40
        if entry + 40 > len(header):
            return None
        virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from(
            "<IIII", header, entry + 8
        )
        extent = max(virtual_size, raw_size)
        if virtual_address <= rva < virtual_address + extent:
            return raw_pointer + (rva - virtual_address)
    return None


def pe_codeview_identity(source: str) -> Optional[CodeViewIdentity]:
    """Read the PE debug directory's CodeView RSDS record.

    Returns None for anything that is not a PE carrying a PDB 7.0 reference,
    including PDB 2.0 (``NB10``) records, which the public symbol server no
    longer serves. Disagreeing records raise rather than picking one.
    """
    path = Path(source)
    size = path.stat().st_size
    with path.open("rb") as stream:
        header = stream.read(MAX_HEADER_BYTES)
        if len(header) < 64 or header[:2] != b"MZ":
            return None
        pe = int.from_bytes(header[60:64], "little")
        if pe < 64 or pe + 24 > len(header) or header[pe : pe + 4] != b"PE\0\0":
            return None
        count = int.from_bytes(header[pe + 6 : pe + 8], "little")
        optional_size = int.from_bytes(header[pe + 20 : pe + 22], "little")
        optional = pe + 24
        if optional + 2 > len(header):
            return None
        magic = int.from_bytes(header[optional : optional + 2], "little")
        if magic == 0x10B:
            directory_count, directory = optional + 92, optional + 96
        elif magic == 0x20B:
            directory_count, directory = optional + 108, optional + 112
        else:
            return None
        if directory_count + 4 > len(header):
            return None
        if int.from_bytes(header[directory_count : directory_count + 4], "little") <= (
            IMAGE_DIRECTORY_ENTRY_DEBUG
        ):
            return None
        entry = directory + IMAGE_DIRECTORY_ENTRY_DEBUG * 8
        if entry + 8 > len(header):
            return None
        debug_rva, debug_size = struct.unpack_from("<II", header, entry)
        if not debug_rva or not debug_size:
            return None
        sections = pe + 24 + optional_size
        offset = _section_offset(header, pe, count, sections, debug_rva)
        if offset is None:
            return None

        found = []
        entries = min(
            debug_size // DEBUG_DIRECTORY_ENTRY_BYTES, MAX_DEBUG_DIRECTORY_ENTRIES
        )
        for index in range(entries):
            at = offset + index * DEBUG_DIRECTORY_ENTRY_BYTES
            if at + DEBUG_DIRECTORY_ENTRY_BYTES > size:
                break
            stream.seek(at)
            record = stream.read(DEBUG_DIRECTORY_ENTRY_BYTES)
            if len(record) < DEBUG_DIRECTORY_ENTRY_BYTES:
                break
            kind, data_size, _, data_pointer = struct.unpack_from("<IIII", record, 12)
            if kind != IMAGE_DEBUG_TYPE_CODEVIEW:
                continue
            if not data_pointer or data_size < 25 or data_pointer + data_size > size:
                continue
            stream.seek(data_pointer)
            payload = stream.read(min(data_size, MAX_CODEVIEW_RECORD_BYTES))
            if len(payload) < 25 or payload[:4] != b"RSDS":
                continue
            terminator = payload.find(b"\0", 24)
            if terminator < 0:
                continue
            try:
                name = safe_symbol_name(
                    payload[24:terminator].decode("utf-8", "strict")
                )
            except (ValueError, UnicodeDecodeError):
                continue
            found.append(
                CodeViewIdentity(
                    name=name,
                    guid=format_guid(payload[4:20]),
                    age=int.from_bytes(payload[20:24], "little"),
                )
            )

    if not found:
        return None
    if any(item != found[0] for item in found[1:]):
        raise ValueError("The PE carries disagreeing CodeView records")
    return found[0]


def pdb_codeview_identity(path: Path) -> Optional[CodeViewIdentity]:
    """Read GUID and age from a PDB 7.0 file's own PDB-Info stream.

    Ghidra's force-load deliberately skips its own identity check, so this is
    what keeps a stale or unrelated PDB from attaching another build's names to
    these addresses. Returns None for anything that is not a readable PDB 7.0.
    """
    try:
        size = path.stat().st_size
        with path.open("rb") as stream:
            header = stream.read(56)
            if len(header) < 56 or header[:32] != MSF_MAGIC:
                return None
            block_size, _, block_count, directory_bytes, _, block_map = (
                struct.unpack_from("<IIIIII", header, 32)
            )
            if block_size < 512 or block_size > 65536 or block_size & (block_size - 1):
                return None
            if not directory_bytes or block_map >= block_count:
                return None
            if block_count * block_size > size + block_size:
                return None

            def read_block(index: int) -> bytes:
                if index >= block_count or index * block_size >= size:
                    raise ValueError("Block index outside the file")
                stream.seek(index * block_size)
                return stream.read(block_size)

            directory_blocks = -(-directory_bytes // block_size)
            map_bytes = read_block(block_map)
            if len(map_bytes) < directory_blocks * 4:
                return None
            indices = struct.unpack_from(f"<{directory_blocks}I", map_bytes, 0)
            directory = b"".join(read_block(index) for index in indices)[
                :directory_bytes
            ]

            if len(directory) < 4:
                return None
            streams = struct.unpack_from("<I", directory, 0)[0]
            if streams <= PDB_INFO_STREAM or 4 + streams * 4 > len(directory):
                return None
            sizes = struct.unpack_from(f"<{streams}I", directory, 4)
            cursor = 4 + streams * 4
            for number, stream_size in enumerate(sizes):
                blocks = (
                    0 if stream_size == 0xFFFFFFFF else -(-stream_size // block_size)
                )
                if cursor + blocks * 4 > len(directory):
                    return None
                if number == PDB_INFO_STREAM:
                    if stream_size < 28:
                        return None
                    info = struct.unpack_from(f"<{blocks}I", directory, cursor)
                    payload = b"".join(read_block(index) for index in info)[:28]
                    if len(payload) < 28:
                        return None
                    age = struct.unpack_from("<I", payload, 8)[0]
                    return CodeViewIdentity(
                        name=path.name, guid=format_guid(payload[12:28]), age=age
                    )
                cursor += blocks * 4
    except (OSError, ValueError, struct.error):
        return None
    return None


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(DOWNLOAD_CHUNK_BYTES), b""):
            digest.update(chunk)
    return digest.hexdigest()


class _HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    """The public symbol server redirects to a CDN; never accept plaintext."""

    def redirect_request(self, request, fp, code, msg, headers, newurl):
        if not newurl.startswith("https://"):
            raise urllib.error.URLError("Symbol server redirected to plaintext")
        return super().redirect_request(request, fp, code, msg, headers, newurl)


def _download(url: str, destination: Path, timeout: int) -> Path:
    """Fetch one symbol file into the cache directory, atomically and bounded.

    Unlike the Binary Ninja relay, which strips proxies so a loopback session
    token cannot leak, this is an unauthenticated fetch from a public server and
    environment proxies are honored. The URL encodes the analyzed binary's build
    identity, so it is kept out of raised errors.
    """
    destination.parent.mkdir(parents=True, exist_ok=True)
    client = urllib.request.build_opener(_HttpsOnlyRedirects())
    request = urllib.request.Request(url, headers={"User-Agent": "ClawMark"})
    descriptor, temporary = tempfile.mkstemp(prefix=".pending-", dir=destination.parent)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            try:
                with client.open(request, timeout=timeout) as stream:
                    total = 0
                    while True:
                        chunk = stream.read(DOWNLOAD_CHUNK_BYTES)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > MAX_SYMBOL_FILE_BYTES:
                            raise ValueError("Symbol file exceeds the size limit")
                        handle.write(chunk)
            except urllib.error.HTTPError as error:
                raise RuntimeError(
                    f"Symbol server rejected the request (HTTP {error.code})"
                ) from None
            except (urllib.error.URLError, TimeoutError, OSError):
                raise RuntimeError(
                    "Cannot reach the symbol server; "
                    "use --symbols local to continue without downloading"
                ) from None
        os.replace(temporary, destination)
        return destination
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _verified(
    path: Path,
    requested: CodeViewIdentity,
    origin: str,
    network: bool,
    *,
    snapshot: Optional[InputSnapshot] = None,
) -> SymbolFile:
    """Accept a candidate only when its own identity matches the binary's."""
    actual = pdb_codeview_identity(path)
    if actual is None:
        raise RuntimeError(f"{path} is not a readable PDB 7.0 symbol file")
    if not actual.matches(requested):
        raise RuntimeError(
            f"{path} does not belong to this binary "
            f"(file GUID {actual.guid}, binary GUID {requested.guid}); "
            "remove it or pass --symbols off"
        )
    return SymbolFile(
        path=path,
        identity=requested,
        file_age=actual.age,
        sha256=snapshot.sha256 if snapshot is not None else _file_sha256(path),
        origin=origin,
        network_request=network,
        snapshot=snapshot,
    )


def resolve_symbols(
    source: str,
    *,
    cache_dir: Path,
    mode: str,
    symbol_file: Optional[str] = None,
    server: Optional[str] = None,
    timeout: int = 60,
) -> SymbolResolution:
    """Find and verify the symbol file for one binary under an explicit policy."""
    resolved = str(Path(source).resolve())
    return _resolve_symbols(
        resolved,
        resolved,
        cache_dir,
        SymbolOptions(mode, symbol_file, server, timeout),
        _verified,
    )


def _resolve_symbols(
    original: str,
    binary_path: str,
    cache_dir: Path,
    options: SymbolOptions,
    verify: Callable[[Path, CodeViewIdentity, str, bool], SymbolFile],
) -> SymbolResolution:
    mode, symbol_file = options.mode, options.symbol_file

    def outcome(status: str, detail: str = "", requested=None, applied=None):
        return SymbolResolution(
            source=original,
            mode=mode,
            status=status,
            detail=detail,
            requested=requested,
            symbol_file=applied,
        )

    if mode == "off" and not symbol_file:
        return outcome("off", "Symbol files are disabled")

    requested = pe_codeview_identity(binary_path)
    if requested is None:
        with open(binary_path, "rb") as stream:
            portable = stream.read(2) == b"MZ"
        if not portable:
            return outcome("unsupported_format", "Not a PE; no symbol file applies")
        return outcome("absent", "The PE carries no PDB 7.0 reference")

    symbols = Path(cache_dir) / "symbols" / requested.cache_key()
    candidates = []
    if symbol_file:
        supplied = Path(symbol_file)
        if not supplied.is_file():
            raise RuntimeError(f"Symbol file not found: {symbol_file}")
        candidates.append((supplied, "supplied"))
    candidates.append((symbols / requested.name, "cache"))
    candidates.append((Path(original).parent / requested.name, "adjacent"))

    for path, origin in candidates:
        if path.is_file():
            applied = verify(path, requested, origin, False)
            return outcome("applied", "", requested, applied)

    if mode != "download":
        return outcome(
            "not_found",
            f"No local {requested.name}; use --symbols download to fetch it",
            requested,
        )

    url = symbol_server_url(options.server or DEFAULT_SYMBOL_SERVER, requested)
    destination = symbols / requested.name
    downloaded = _download(url, destination, options.timeout)
    try:
        applied = verify(downloaded, requested, "symbol_server", True)
    except RuntimeError:
        # A server that answered with the wrong file must not poison the cache.
        downloaded.unlink(missing_ok=True)
        raise
    return outcome("applied", "", requested, applied)


@contextmanager
def prepared_symbols(
    binary: InputSnapshot,
    *,
    cache_dir: Path,
    options: SymbolOptions,
    supplied: Optional[SymbolResolution] = None,
) -> Iterator[SymbolResolution]:
    """Resolve from copied PE/PDB bytes, retaining their ownership until close.

    A caller's earlier resolution is accepted only after rechecking its binary
    reference and the exact PDB content. Historical GUID verification alone
    cannot establish the bytes later imported by the native analyzer.
    """
    binary.verify()
    with ExitStack() as resources:

        def verify(
            path: Path, requested: CodeViewIdentity, origin: str, network: bool
        ) -> SymbolFile:
            snapshot = resources.enter_context(input_snapshot(path))
            result = _verified(
                snapshot.path, requested, origin, network, snapshot=snapshot
            )
            snapshot.verify()
            return result

        if supplied is not None:
            if supplied.source != str(binary.original_path):
                raise ValueError("Symbol resolution belongs to a different binary")
            if (supplied.mode != "off" or supplied.symbol_file is not None) and (
                pe_codeview_identity(str(binary.path)) != supplied.requested
            ):
                raise InputChangedError(
                    "Binary symbol reference changed after resolution"
                )
            applied = supplied.symbol_file
            if applied is not None:
                current = verify(
                    applied.path,
                    applied.identity,
                    applied.origin,
                    applied.network_request,
                )
                if current.sha256 != applied.sha256:
                    raise InputChangedError("Symbol file changed after resolution")
                result = replace(supplied, symbol_file=current)
            else:
                result = supplied
        else:
            result = _resolve_symbols(
                str(binary.original_path), str(binary.path), cache_dir, options, verify
            )
        yield result


def symbol_provenance(resolution: Optional[SymbolResolution]) -> Dict:
    """The manifest block; every key is present for every status."""
    if resolution is None:
        return {
            "schema_version": SYMBOL_PROVENANCE_SCHEMA,
            "mode": "off",
            "status": "unsupported_backend",
            "detail": "This backend does not consume symbol files",
            "requested": None,
            "applied": None,
        }
    requested = resolution.requested
    applied = resolution.symbol_file
    return {
        "schema_version": SYMBOL_PROVENANCE_SCHEMA,
        "mode": resolution.mode,
        "status": resolution.status,
        "detail": resolution.detail,
        "requested": (
            None
            if requested is None
            else {
                "kind": "pdb",
                "name": requested.name,
                "guid": requested.guid,
                "age": requested.age,
            }
        ),
        "applied": (
            None
            if applied is None
            else {
                "name": applied.identity.name,
                "guid": applied.identity.guid,
                "age": applied.identity.age,
                "file_age": applied.file_age,
                "sha256": applied.sha256,
                "origin": applied.origin,
                "network_request": applied.network_request,
                "verified": "guid",
                **(
                    {"input_verification": applied.snapshot.verification_record()}
                    if applied.snapshot is not None
                    else {}
                ),
            }
        ),
    }


def describe_symbols(resolution: SymbolResolution) -> str:
    """One line for the console, so the applied policy is never invisible."""
    applied = resolution.symbol_file
    if applied is not None:
        return (
            f"Symbols: {applied.identity.name} "
            f"({applied.identity.guid}/{applied.identity.age}, {applied.origin})"
        )
    return f"Symbols: none applied ({resolution.status}) - {resolution.detail}"


def identity_fields(resolution: Optional[SymbolResolution]) -> Dict:
    """The cache-identity contribution, empty when no symbol file is applied.

    Absent rather than null so a run that applies no symbol file keeps the
    fingerprint it had before this feature existed, and its native project and
    cached decompilations stay reusable.
    """
    applied = resolution.symbol_file if resolution else None
    if applied is None:
        return {}
    return {
        "symbol_file": {
            "kind": "pdb",
            "name": applied.identity.name,
            "guid": applied.identity.guid,
            "age": applied.identity.age,
            "sha256": applied.sha256,
            # How the file is handed to the backend; a change in application
            # policy must invalidate analysis even for the same PDB.
            "apply": "force-load-v1",
        }
    }


def symbol_source_histogram(functions: List[Dict]) -> Dict[str, int]:
    """Count recovered name provenance, so the effect is measurable."""
    counts: Dict[str, int] = {}
    for item in functions:
        source = (item.get("provenance") or {}).get("symbol_source")
        if source:
            counts[source] = counts.get(source, 0) + 1
    return dict(sorted(counts.items()))


__all__ = [
    "SYMBOL_MODES",
    "DEFAULT_SYMBOL_SERVER",
    "CodeViewIdentity",
    "SymbolFile",
    "SymbolOptions",
    "SymbolResolution",
    "describe_symbols",
    "format_guid",
    "identity_fields",
    "pdb_codeview_identity",
    "pe_codeview_identity",
    "prepared_symbols",
    "resolve_symbols",
    "safe_symbol_name",
    "symbol_provenance",
    "symbol_server_url",
    "symbol_source_histogram",
]
