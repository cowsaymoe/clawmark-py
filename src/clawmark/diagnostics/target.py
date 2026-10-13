"""Bounded header observations, separate from native import support."""

from pathlib import Path
from typing import Dict

from clawmark.backends.errors import BackendError, UnsupportedTarget
from clawmark.backends.packing import is_upx_packed_pe


def target_header(source: Path) -> Dict:
    with source.open("rb") as stream:
        header = stream.read(65536)
    info = {
        "format": "unknown",
        "architecture": "unknown",
        "bits": None,
        "endianness": "unknown",
        "origin": "file_header",
    }

    def invalid():
        raise BackendError(
            "Target has a truncated or malformed executable header",
            code="invalid_target_header",
        )

    if header.startswith(b"\x7fELF"):
        if (
            len(header) < 16
            or header[4] not in (1, 2)
            or header[5] not in (1, 2)
            or header[6] != 1
        ):
            invalid()
        bits, endian = (
            (32 if header[4] == 1 else 64),
            ("little" if header[5] == 1 else "big"),
        )
        minimum = 52 if bits == 32 else 64
        size_offset = 40 if bits == 32 else 52
        if (
            len(header) < minimum
            or int.from_bytes(header[size_offset : size_offset + 2], endian) < minimum
        ):
            invalid()
        machine = int.from_bytes(header[18:20], endian)
        info.update(
            format="elf",
            architecture={3: "x86", 62: "x86_64", 40: "arm", 183: "aarch64"}.get(
                machine, "unknown"
            ),
            bits=bits,
            endianness=endian,
            machine=machine,
        )
    elif header.startswith(b"MZ"):
        if is_upx_packed_pe(str(source)):
            raise UnsupportedTarget(
                "Recognized UPX-packed PE: prepare a separate unpacked input before reconstruction",
                code="packed_target",
            )
        if len(header) < 64:
            invalid()
        offset = int.from_bytes(header[60:64], "little")
        if offset + 26 > len(header):
            if offset + 26 <= source.stat().st_size:
                return {
                    **info,
                    "limitations": [
                        "PE header is outside the 64 KiB inspection window."
                    ],
                }
            invalid()
        if offset < 64 or header[offset : offset + 4] != b"PE\0\0":
            invalid()
        machine = int.from_bytes(header[offset + 4 : offset + 6], "little")
        optional_size = int.from_bytes(header[offset + 20 : offset + 22], "little")
        magic = int.from_bytes(header[offset + 24 : offset + 26], "little")
        if magic not in (0x10B, 0x20B) or optional_size < (
            96 if magic == 0x10B else 112
        ):
            invalid()
        if offset + 24 + optional_size > source.stat().st_size:
            invalid()
        info.update(
            format="pe",
            architecture={
                0x14C: "x86",
                0x8664: "x86_64",
                0x1C4: "arm",
                0xAA64: "aarch64",
            }.get(machine, "unknown"),
            bits=32 if magic == 0x10B else 64,
            endianness="little",
            machine=machine,
        )
    elif header[:4] in (
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
    ):
        endian = "big" if header[0] == 0xFE else "little"
        bits = 64 if 0xCF in (header[0], header[3]) else 32
        if len(header) < (32 if bits == 64 else 28):
            invalid()
        machine = int.from_bytes(header[4:8], endian)
        info.update(
            format="mach-o",
            architecture={
                7: "x86",
                0x1000007: "x86_64",
                12: "arm",
                0x100000C: "aarch64",
            }.get(machine, "unknown"),
            bits=bits,
            endianness=endian,
            machine=machine,
        )
    else:
        info["limitations"] = [
            "Format not identified by this bounded preflight; native applicability is unknown."
        ]
    return info
