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
