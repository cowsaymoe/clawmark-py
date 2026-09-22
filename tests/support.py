"""Static backend fixture shared by offline tests and synthetic benchmarks."""

import contextlib
import struct


def upx_pe_header() -> bytes:
    """Synthetic packed PE headers with no executable code or payload."""
    header = bytearray(1024)
    header[:2] = b"MZ"
    struct.pack_into("<I", header, 60, 128)
    header[128:132] = b"PE\0\0"
    struct.pack_into("<H", header, 134, 2)
    struct.pack_into("<H", header, 148, 224)
    start = 128 + 24 + 224
    for index, (name, virtual_size, raw_size) in enumerate(
        ((b"UPX0", 8192, 0), (b"UPX1", 4096, 512))
    ):
        offset = start + index * 40
        header[offset : offset + len(name)] = name
        struct.pack_into("<I", header, offset + 8, virtual_size)
        struct.pack_into("<I", header, offset + 16, raw_size)
    header[992:996] = b"UPX!"
    return bytes(header)


def codeview_pe(
    guid: bytes = bytes(range(16)),
    age: int = 1,
    name: bytes = b"sample.pdb",
    signature: bytes = b"RSDS",
    magic: int = 0x20B,
    directory_entries: int = 1,
) -> bytes:
    """Synthetic PE headers carrying a CodeView debug record and no code."""
    image = bytearray(0x800)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 60, 128)
    image[128:132] = b"PE\0\0"
    struct.pack_into("<H", image, 134, 1)  # one section
    optional_size = 240 if magic == 0x20B else 224
    struct.pack_into("<H", image, 148, optional_size)
    optional = 152
    struct.pack_into("<H", image, optional, magic)
    counts, directory = (
        (optional + 108, optional + 112)
        if magic == 0x20B
        else (optional + 92, optional + 96)
    )
    struct.pack_into("<I", image, counts, 16)
    record_bytes = 24 + len(name) + 1
    debug_size = 28 * max(directory_entries, 1)
    struct.pack_into("<II", image, directory + 6 * 8, 0x1000, debug_size)

    sections = 128 + 24 + optional_size
    image[sections : sections + 6] = b".rdata"
    struct.pack_into("<I", image, sections + 8, 0x200)  # VirtualSize
    struct.pack_into("<I", image, sections + 12, 0x1000)  # VirtualAddress
    struct.pack_into("<I", image, sections + 16, 0x200)  # SizeOfRawData
    struct.pack_into("<I", image, sections + 20, 0x400)  # PointerToRawData

    for index in range(max(directory_entries, 1)):
        entry = 0x400 + index * 28
        payload = 0x500 + index * 0x40
        struct.pack_into("<I", image, entry + 12, 2)  # IMAGE_DEBUG_TYPE_CODEVIEW
        struct.pack_into("<I", image, entry + 16, record_bytes)
        struct.pack_into("<I", image, entry + 20, 0x1100 + index * 0x40)
        struct.pack_into("<I", image, entry + 24, payload)
        image[payload : payload + 4] = signature
        # Later records get a different GUID so disagreement is detectable.
        image[payload + 4 : payload + 20] = bytes((byte + index) % 256 for byte in guid)
        struct.pack_into("<I", image, payload + 20, age)
        image[payload + 24 : payload + 24 + len(name)] = name
    return bytes(image)


def pdb7_file(guid: bytes = bytes(range(16)), age: int = 1) -> bytes:
    """A minimal MSF 7.00 container whose stream 1 carries GUID and age."""
    block = 512
    image = bytearray(block * 5)
    image[:32] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"
    directory_bytes = 16
    struct.pack_into("<IIIIII", image, 32, block, 1, 5, directory_bytes, 0, 2)
    # Stream directory: two streams, the second holding the PDB info stream.
    struct.pack_into("<IIII", image, block * 1, 2, 0, 28, 3)
    struct.pack_into("<I", image, block * 2, 1)  # block map -> directory block
    struct.pack_into("<II", image, block * 3, 20000404, 0)  # version, signature
    struct.pack_into("<I", image, block * 3 + 8, age)
    image[block * 3 + 12 : block * 3 + 28] = guid
    return bytes(image)


class FakeBackend:
    def __init__(self, codes=None):
        self.codes = codes or {"0x1000": "int main(void) { return 0; }"}
        self.opens = 0
        self.decompilations = []
        self.fail = set()
        self.version = "fixture-1"
        self.active_decompiler = "fixture"

    def identity(self):
        return {"backend": "fixture", "version": self.version}

    def deadline(self, seconds=60):
        return contextlib.nullcontext()

    def open_binary(self, source, deep=False):
        self.opens += 1
        return True

    def get_binary_info(self, source):
        return {
            "architecture": "x86",
            "format": "elf",
            "bits": 64,
            "endianness": "little",
        }

    def get_functions_list(self):
        return [
            {
                "name": "main"
                if address == "0x1000"
                else f"fcn.{int(address, 16):08x}",
                "address": address,
                "offset": int(address, 16),
                "size": len(code),
            }
            for address, code in self.codes.items()
        ]

    def decompile_function(self, address, decompiler):
        self.decompilations.append(address)
        if address in self.fail:
            raise TimeoutError("fixture interrupted")
        return self.codes[address]

    def get_function_signature(self, address):
        return ""

    def get_data_symbols(self):
        return []

    get_sections = get_data_symbols
    get_imports = get_data_symbols
    get_exports = get_data_symbols
    get_strings = get_data_symbols
    get_detected_types = get_data_symbols

    def get_string_flag_map(self):
        return {}

    def get_call_graph(self, functions):
        return {}

    def close(self):
        pass
