#!/usr/bin/env python3
"""
emulate_compute_record_size.py -- dynamic verification for Report 01.

Executes the REAL machine code of winlogon.exe's compute_record_size
(0x1400a102c) and its helper get_wide_string_byte_size (0x1400a10b8), lifted
byte-for-byte out of the shipped binary, inside a Unicorn CPU emulator.

Nothing is executed on the host and no Windows component is contacted: the
bytes run in an isolated emulated address space with a synthetic stack and a
synthetic record. This is a dynamic test of the finding without any risk.

Requires: pip install unicorn
Usage:    python emulate_compute_record_size.py <path-to-winlogon.exe>
"""

import struct
import sys

from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
from unicorn.x86_const import (
    UC_X86_REG_RSP,
    UC_X86_REG_RCX,
    UC_X86_REG_RDX,
    UC_X86_REG_RAX,
)

IMAGE_BASE = 0x140000000
COMPUTE_RECORD_SIZE = 0x1400A102C

CODE_BASE, CODE_SIZE = 0x1400A0000, 0x3000
STACK_BASE, STACK_SIZE = 0x00200000, 0x10000
DATA_BASE, DATA_SIZE = 0x00300000, 0x10000

RECORD = DATA_BASE + 0x000  # the 0x20-byte CTX record
OUT_SIZE = DATA_BASE + 0x100  # int* out_size
BLOB = DATA_BASE + 0x200  # dummy blob storage
RETURN_MAGIC = 0x00900000  # emulation stops here


def load_text(path):
    """Map winlogon's .text bytes covering both routines."""
    data = open(path, "rb").read()
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    nsec = struct.unpack_from("<H", data, pe + 6)[0]
    optsz = struct.unpack_from("<H", data, pe + 20)[0]
    off = pe + 24 + optsz
    for _ in range(nsec):
        name = data[off : off + 8].rstrip(b"\0").decode()
        vsz, va, rsz, rptr = struct.unpack_from("<IIII", data, off + 8)
        if name == ".text":
            start = CODE_BASE - (IMAGE_BASE + va)
            return data[rptr + start : rptr + start + CODE_SIZE]
        off += 40
    raise RuntimeError(".text not found")


def run_case(code, record_len, str_a=0, str_b=0, buf=BLOB, writes=None):
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(CODE_BASE, CODE_SIZE)
    uc.mem_map(STACK_BASE, STACK_SIZE)
    uc.mem_map(DATA_BASE, DATA_SIZE)
    uc.mem_write(CODE_BASE, code)
    for addr, blob in (writes or {}).items():
        uc.mem_write(addr, blob)

    # CTX record: {wchar_t *a; wchar_t *b; byte *buf; ULONG len; ULONG flags;}
    uc.mem_write(RECORD, struct.pack("<QQQII", str_a, str_b, buf, record_len, 0))
    uc.mem_write(OUT_SIZE, b"\xcc\xcc\xcc\xcc")  # poison, so we see a real write

    # Microsoft x64: rcx = record, rdx = out_size. Leave shadow space above rsp.
    rsp = STACK_BASE + 0x8000
    uc.mem_write(rsp, struct.pack("<Q", RETURN_MAGIC))
    uc.reg_write(UC_X86_REG_RSP, rsp)
    uc.reg_write(UC_X86_REG_RCX, RECORD)
    uc.reg_write(UC_X86_REG_RDX, OUT_SIZE)

    uc.emu_start(COMPUTE_RECORD_SIZE, RETURN_MAGIC)

    out = struct.unpack("<I", uc.mem_read(OUT_SIZE, 4))[0]
    ret = uc.reg_read(UC_X86_REG_RAX) & 0xFF
    return ret, out


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "winlogon.exe"
    code = load_text(path)

    print(
        "Executing winlogon.exe compute_record_size @ 0x%X under emulation"
        % COMPUTE_RECORD_SIZE
    )
    print("(real shipped bytes; str_a = str_b = NULL so both string sizes are 0)\n")
    print(
        "  %-14s %-10s %-12s %s"
        % ("record->len", "returns", "*out_size", "bytes pack_record_fields copies")
    )
    print("  " + "-" * 78)

    threshold = 0x100000000 - (0x102 + 0x102 + 0x20)
    cases = [
        0x100,
        0x10000,
        0x7FFFFFFF,
        0xFFFFFDDB,
        threshold,
        0xFFFFFFDF,
        0xFFFFFFE0,
        0xFFFFFFF0,
        0xFFFFFFFF,
    ]

    wrapped = []
    for n in cases:
        ret, out = run_case(code, n)
        true_size = 0x20 + n
        flag = ""
        if ret and out < true_size:
            flag = "  <== WRAPPED, undersized by %d" % (true_size - out)
            wrapped.append((n, out))
        print(
            "  0x%08X     %-10s 0x%08X   %-12d%s"
            % (n, "TRUE" if ret else "FALSE", out, true_size, flag)
        )

    print("\n  Lowest wrapping length overall: 0x%08X" % threshold)
    print(
        "    (reached only with BOTH strings at their 0x80-char cap, contributing 0x102 each;"
    )
    print(
        "     with the strings absent, as in the table above, the threshold is 0xFFFFFFE0)"
    )
    if wrapped:
        print(
            "  Emulation confirms the defect on shipped code. First wrapping input: 0x%08X -> *out_size = 0x%08X"
            % (wrapped[0][0], wrapped[0][1])
        )
    else:
        print("  No wrap observed -- investigate.")

    # Controls: the two strings really are bounded, so they cannot be used to wrap.
    long_str = BLOB + 0x1000
    print(
        "\n  Controls on the string fields (get_wide_string_byte_size cap = 0x80 chars):"
    )

    ok_str = ("A" * 0x80).encode("utf-16-le") + b"\x00\x00"
    ret, out = run_case(code, 0, str_a=long_str, buf=0, writes={long_str: ok_str})
    print(
        "    str_a = 0x80 chars (at the cap)  -> returns %-5s *out_size = 0x%08X (0x20 + 0x102)"
        % ("TRUE" if ret else "FALSE", out)
    )

    big_str = ("A" * 0x81).encode("utf-16-le") + b"\x00\x00"
    ret, out = run_case(code, 0, str_a=long_str, buf=0, writes={long_str: big_str})
    print(
        "    str_a = 0x81 chars (over cap)    -> returns %-5s *out_size = 0x%08X  (rejected)"
        % ("TRUE" if ret else "FALSE", out)
    )


if __name__ == "__main__":
    main()
