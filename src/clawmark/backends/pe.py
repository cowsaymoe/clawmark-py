"""Bounded PE header metadata independent of decompiler symbol names."""

from typing import Dict, Optional


def pe_image_info(source: str, image_base: Optional[str] = None) -> Dict:
    """Read the loader entry RVA, retaining the backend's actual load address.

    Exported functions are also external entry points in native analysis tools.
    Only AddressOfEntryPoint identifies the loader entry; it is not necessarily
    main, DllMain, or DriverEntry. Zero or non-executable RVAs establish no entry.
    """
    with open(source, "rb") as handle:
        header = handle.read(64 * 1024)
    if len(header) < 64 or header[:2] != b"MZ":
        return {}
    pe = int.from_bytes(header[60:64], "little")
    if pe < 64 or pe + 24 > len(header) or header[pe : pe + 4] != b"PE\0\0":
        return {}
    optional = pe + 24
    size = int.from_bytes(header[pe + 20 : pe + 22], "little")
    sections = int.from_bytes(header[pe + 6 : pe + 8], "little")
    if size < 72 or optional + size + sections * 40 > len(header):
        return {}
    magic = int.from_bytes(header[optional : optional + 2], "little")
    if magic not in (0x10B, 0x20B):
        return {}

    def field(offset: int, length: int = 4) -> int:
        return int.from_bytes(
            header[optional + offset : optional + offset + length], "little"
        )

    bits = 64 if magic == 0x20B else 32
    linked_base = field(24, 8) if bits == 64 else field(28)
    loaded_base = int(image_base, 0) if image_base is not None else linked_base
    rva = field(16)
    executable = False
    for index in range(sections):
        start = optional + size + index * 40
        virtual_size = int.from_bytes(header[start + 8 : start + 12], "little")
        section_rva = int.from_bytes(header[start + 12 : start + 16], "little")
        raw_size = int.from_bytes(header[start + 16 : start + 20], "little")
        flags = int.from_bytes(header[start + 36 : start + 40], "little")
        if section_rva <= rva < section_rva + min(virtual_size or raw_size, raw_size):
            executable |= bool(flags & 0x20000000)
    valid_entry = (
        executable and 0 < rva < field(56) and 0 <= loaded_base + rva < 1 << bits
    )
    return {
        "entry_point": hex(loaded_base + rva) if valid_entry else None,
        "entry_point_origin": "pe_header" if valid_entry else None,
        "pe": {
            "entry_rva": hex(rva),
            "linked_image_base": hex(linked_base),
            "subsystem": field(68, 2),
            "is_dll": bool(
                int.from_bytes(header[pe + 22 : pe + 24], "little") & 0x2000
            ),
            "dll_characteristics": field(70, 2),
        },
    }
