# Proof-of-concept material

Target: `winlogon.exe` 10.0.26100.9444 (Windows 11 24H2)
SHA-256: `e2fc3b31ce2c45f33c1035549511be8fca08679353e79823f4eca38d99e2ea9f`

## Status of dynamic testing

| Claim | How verified |
|---|---|
| `compute_record_size` wraps and reports success | **Dynamic** — real shipped bytes executed under emulation (`emulate_compute_record_size.py`) |
| String fields are genuinely capped at 0x80 chars | **Dynamic** — same harness, control cases |
| Caller's overflow guard accepts the wrapped value | Modelled in C (`ctx_size_model.c`) from the disassembly |
| `GetShortPathNameW` non-zero return leaves an unterminated buffer | **Dynamic** — measured on Windows 11 26100 (`test_getshortpathname.ps1`) |
| Interface registration, endpoint, security callback | Static, from the binary (commands below) |
| NDR conformance descriptor, absence of `[range()]` | Static, from the binary's own format strings |
| End-to-end trigger against a live winlogon | **Not attempted.** See below. |

The end-to-end trigger is not included and was not run. Reaching the defect means driving a ~4 GiB
conformant array into a critical SYSTEM process; if it works the machine bugchecks, and the host these
artifacts were produced on runs the *identical* binary (same SHA-256) in the analyst's own interactive
session. The single unresolved question — whether the NDR runtime will unmarshal a conformant array of
~4.29e9 elements at all — is answerable inside the RPC runtime far more definitively than from a black-box
sweep, and is flagged as such in Report 01.

## `emulate_compute_record_size.py` — Report 01

Executes the real machine code of `compute_record_size` (`0x1400a102c`) and `get_wide_string_byte_size`
(`0x1400a10b8`), lifted byte-for-byte from the shipped binary, inside a Unicorn x86-64 emulator with a
synthetic stack and record. No Windows component is contacted.

```
pip install unicorn
python emulate_compute_record_size.py path\to\winlogon.exe
```

Expected output:

```
  record->len    returns    *out_size    bytes pack_record_fields copies
  ------------------------------------------------------------------------------
  0x00000100     TRUE       0x00000120   288
  0x00010000     TRUE       0x00010020   65568
  0x7FFFFFFF     TRUE       0x8000001F   2147483679
  0xFFFFFDDB     TRUE       0xFFFFFDFB   4294966779
  0xFFFFFDDC     TRUE       0xFFFFFDFC   4294966780
  0xFFFFFFDF     TRUE       0xFFFFFFFF   4294967295
  0xFFFFFFE0     TRUE       0x00000000   4294967296    <== WRAPPED, undersized by 4294967296
  0xFFFFFFF0     TRUE       0x00000010   4294967312    <== WRAPPED, undersized by 4294967296
  0xFFFFFFFF     TRUE       0x0000001F   4294967327    <== WRAPPED, undersized by 4294967296

  Controls on the string fields (get_wide_string_byte_size cap = 0x80 chars):
    str_a = 0x80 chars (at the cap)  -> returns TRUE  *out_size = 0x00000122 (0x20 + 0x102)
    str_a = 0x81 chars (over cap)    -> returns FALSE *out_size = 0x00000000  (rejected)
```

Note the two thresholds. With the optional strings absent the sum wraps at `0xFFFFFFE0`; the lowest
wrapping length overall is `0xFFFFFDDC`, reachable only when both strings sit at their `0x80`-character cap
and contribute `0x102` bytes each. The controls confirm those caps are enforced, so the blob length is the
only input that can drive the wrap.

## `test_getshortpathname.ps1` — Report 02

Calls `GetShortPathNameW` with undersized buffers pre-filled with a non-NUL sentinel, showing that a
non-zero return can mean failure and that the buffer is left unterminated — the state winlogon forwards to
`RtlInitUnicodeStringEx`.

```
powershell -ExecutionPolicy Bypass -File test_getshortpathname.ps1
```

## `ctx_size_model.c` — Report 01

Self-contained model of the defect. It reimplements three winlogon routines exactly as they appear in the
shipped binary's disassembly and shows that the size calculation and the subsequent copy disagree by `2^32`
bytes once the caller-supplied blob length crosses the wrap threshold.

Touches nothing on the system: no registry, no RPC, no files, no privileged calls. Runs anywhere, including
on non-Windows hosts.

### Build

```
cl /W4 /Fe:ctx_size_model.exe ctx_size_model.c        # MSVC
gcc -Wall -Wextra -O0 -o ctx_size_model ctx_size_model.c
```

### Expected output

```
Wrap threshold: record->len >= 2^32 - (0x102 + 0x102 + 0x20) = 0xFFFFFDDC

  benign                       record->len = 0x00000100
      compute_record_size()     -> SUCCESS, *out_size = 0x00000120 (288)
      caller overflow guard     -> ACCEPTED, running total = 0x000002A8
      pack_record_fields writes -> 288 bytes (0x120)
      (consistent)

  largest non-wrapping         record->len = 0xFFFFFFDF
      compute_record_size()     -> SUCCESS, *out_size = 0xFFFFFFFF (4294967295)
      caller overflow guard     -> rejected, running total = 0x00000000
      pack_record_fields writes -> 4294967295 bytes (0xFFFFFFFF)
      (consistent)

  wraps to 0                   record->len = 0xFFFFFFE0
      compute_record_size()     -> SUCCESS, *out_size = 0x00000000 (0)
      caller overflow guard     -> ACCEPTED, running total = 0x00000188
      pack_record_fields writes -> 4294967296 bytes (0x100000000)
      >>> MISMATCH: copy exceeds accounted size by 4294967296 bytes

  wraps to 0x10                record->len = 0xFFFFFFF0
      compute_record_size()     -> SUCCESS, *out_size = 0x00000010 (16)
      caller overflow guard     -> ACCEPTED, running total = 0x00000198
      pack_record_fields writes -> 4294967312 bytes (0x100000010)
      >>> MISMATCH: copy exceeds accounted size by 4294967296 bytes
```

### Why the `0xFFFFFFDF` row matters

That row is the control. The caller's existing overflow guard at `0x1400a1fd4` **correctly rejects** a
record size of `0xFFFFFFFF`, which proves the guard works as intended for values that reach it un-wrapped.
It then **accepts** `0xFFFFFFE0`, because by that point `compute_record_size` has already wrapped the value
down to `0`. The guard is not broken; it is simply positioned one step too late to see this input.

## Independent verification of the static claims

Every claim in Report 01 can be re-derived from the shipped binary. With radare2:

```
# The unguarded 32-bit accumulation
r2 -q -e scr.color=0 -e asm.bytes=false -c 's 0x1400a102c; pD 130' winlogon.exe

# The memcpy that uses the raw length
r2 -q -e scr.color=0 -e asm.bytes=false -c 's 0x1400a0f30; pD 245' winlogon.exe

# The security callback: TokenSessionId comparison, no privilege check
r2 -q -e scr.color=0 -e asm.bytes=false -c 's 0x1400a2ba0; pD 90' winlogon.exe
```

The NDR evidence lives in `MIDL_STUB_DESC` at `0x1400b1b30`:

- `pFormatTypes = 0x1400c57d2`, 352 bytes.
- Within it, `1b 00 01 00 19 00 18 00 00 00 02 5b` — `FC_CARRAY`, element size 1, conformance taken from a
  `ULONG` at structure offset `0x18`.
- `1a 03 20 00 00 00 08 00 36 36 36 08 0d 5b` — `FC_BOGUS_STRUCT`, size `0x20`, members
  `{ptr, ptr, ptr, long, long}`.
- `FC_RANGE` (`0xB7`) occurs **zero** times in that format string, i.e. no `[range()]` bound exists.
- `fCheckBounds = 1`.

Interface and endpoint facts, for locating the server at runtime:

- Interface `12e65dd8-887f-41ef-91bf-8d816c42c2e7` v1.0, `RPC_SERVER_INTERFACE` at `0x1400b1350`.
- `RpcServerUseProtseqW(L"ncalrpc", 10, NULL)` — dynamic endpoint.
- `RpcServerRegisterIfEx(..., 0x28, 1234, func_1400a2ba0)` where
  `0x28 = RPC_IF_ALLOW_SECURE_ONLY | RPC_IF_ALLOW_LOCAL_ONLY`.
- `RpcEpRegisterW` with object UUID `52EF130C-08FD-4388-86B3-6EDF<SessionId:08X>`.
- Dispatch table `0x1400b1b08`; index 0 is `0x1400a31e0`, the context-type-2 stub that reaches the defect.

## Report 02

No code artifact. The reproduction is a registry configuration change plus a logon, described in
`../REPORT-02-getshortpathname.md`.
