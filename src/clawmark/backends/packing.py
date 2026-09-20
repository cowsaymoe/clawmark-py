"""Bounded static checks for known packed inputs; never execute a sample."""

from pathlib import Path


def is_upx_packed_pe(source: str) -> bool:
    """Recognize UPX's PE header, marker, and compressed/empty section pair.

    This deliberately requires corroborating markers. High entropy or a small
    function inventory alone cannot identify packing. False means this pattern
    was not recognized, not that every possible packer has been ruled out.
    """
    with Path(source).open("rb") as stream:
        header = stream.read(64 * 1024)
    if len(header) < 64 or header[:2] != b"MZ":
        return False
    pe = int.from_bytes(header[60:64], "little")
    if pe < 64 or pe + 24 > len(header) or header[pe : pe + 4] != b"PE\0\0":
        return False
    count = int.from_bytes(header[pe + 6 : pe + 8], "little")
    optional_size = int.from_bytes(header[pe + 20 : pe + 22], "little")
    start = pe + 24 + optional_size
    if not count or start + count * 40 > len(header):
        return False
    sections = {}
    for index in range(count):
        offset = start + index * 40
        name = header[offset : offset + 8].rstrip(b"\0")
        virtual_size = int.from_bytes(header[offset + 8 : offset + 12], "little")
        raw_size = int.from_bytes(header[offset + 16 : offset + 20], "little")
        sections[name] = (virtual_size, raw_size)
    empty = sections.get(b"UPX0")
    packed = sections.get(b"UPX1")
    return bool(
        empty
        and empty[0] > 0
        and empty[1] == 0
        and packed
        and packed[1] > 0
        and b"UPX!" in header
    )
