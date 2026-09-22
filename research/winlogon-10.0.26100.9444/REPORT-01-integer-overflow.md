# Unchecked 32-bit integer overflow in winlogon.exe security-context marshaller leads to undersized heap allocation and oversized memcpy

**Target:** `C:\Windows\System32\winlogon.exe`
**Version:** 10.0.26100.9444 (Windows 11 24H2)
**SHA-256:** `e2fc3b31ce2c45f33c1035549511be8fca08679353e79823f4eca38d99e2ea9f`
**Architecture:** x64
**Component:** Secure-desktop local RPC (LRPC) server, interface `12e65dd8-887f-41ef-91bf-8d816c42c2e7` v1.0
**Class:** CWE-190 (Integer Overflow) leading to CWE-122 (Heap Buffer Overflow) / CWE-131 (Incorrect Buffer Size Calculation)

---

## Summary

`winlogon.exe` exposes a local RPC interface used by the secure desktop / credential UI path. One of its
methods accepts a caller-supplied "security context" record containing two bounded wide strings and one
**unbounded** counted byte blob.

The helper that computes the flattened size of that record, `compute_record_size` at **`0x1400a102c`**,
accumulates the three component sizes with plain 32-bit `add` instructions and **no carry/overflow check**.
Every other size accumulation on the same allocation path — in the caller at `0x1400a1fd4` — *is* guarded
with explicit overflow checks, which makes this omission stand out as an oversight rather than a design
choice.

Because the blob length is taken directly from the record (`ULONG` at record offset `+0x18`) and that field
is the NDR `size_is()` conformance value for the blob with **no `[range()]` constraint**, a caller can drive
the sum past `2^32`. The wrapped (small) result is then used for `HeapAlloc`, while
`pack_record_fields` at **`0x1400a0f30`** performs a `memcpy` using the *original*, unwrapped 32-bit length.

The result is a small heap allocation followed by a copy of up to ~4 GiB into it.

## Affected code

Three functions, all verified against the shipped binary at instruction level.

### 1. `compute_record_size` — `0x1400a102c` (the defect)

```
0x1400a1080   cmp   qword [rbx + 0x10], r11     ; record->buf == NULL ?
0x1400a1084   je    0x1400a108a
0x1400a1086   mov   r11d, dword [rbx + 0x18]    ; extra = record->len   (caller-controlled ULONG)
0x1400a108a   mov   ecx, dword [rsp + 0x30]     ; len1  (<= 0x102)
0x1400a108e   mov   eax, dword [rsp + 0x38]     ; len0  (<= 0x102)
0x1400a1092   add   ecx, r11d                   ; <-- 32-bit add, NO carry check
0x1400a1095   add   eax, 0x20                   ; fixed 0x20-byte record header
0x1400a1098   add   ecx, eax                    ; <-- 32-bit add, NO carry check
0x1400a109d   mov   dword [rdi], ecx            ; *out_size = wrapped result
```

Reconstructed C:

```c
if (record[2] != 0)
    extra_size = (ulonglong)*(uint *)(record + 3);      /* record->len */
*out_size = local_res8[0] + (int)extra_size + local_res10[0] + 0x20;
return 1;                                               /* reports success */
```

The two string sizes are properly bounded — `get_wide_string_byte_size(..., 0x80, ...)` at `0x1400a10b8`
caps each at `0x80` characters, i.e. `0x80 * 2 + 2 = 0x102` bytes. Only the blob length is unbounded.

### 2. `func_1400a1fd4` — `0x1400a1fd4` (the allocation site, and the contrast)

Every other contribution to the allocation size is overflow-checked. Representative decompiled form:

```c
uVar5 = local_94 + local_98;
if ((local_98 <= uVar5) && (uVar2 = local_90 + uVar5, uVar5 <= uVar2)) {      /* checked */
    ...
    ((uVar5 = local_80 + uVar2, uVar2 <= uVar5 && (uVar5 <= local_7c + uVar5)))  /* checked */
```

`local_80` and `local_7c` are the two `compute_record_size` results. The check confirms that *adding*
`local_80` does not wrap the running total — it cannot detect that `local_80` was **already** wrapped
inside `compute_record_size`. A wrapped-to-small value passes every guard.

```c
uVar5 = local_7c + uVar5 + 7 & 0xfffffff8;
hHeap = GetProcessHeap();
_Dst  = HeapAlloc(hHeap, 0, (ulonglong)uVar5);      /* undersized */
```

### 3. `pack_record_fields` — `0x1400a0f30` (the copy)

```
0x1400a0fe2   mov   qword [rsi + 0x10], rbp
0x1400a0fe6   mov   rcx, rbp                        ; dest (inside the undersized block)
0x1400a0fe9   mov   r8d, dword [r14 + 0x18]         ; n = record->len, raw, zero-extended to r8
0x1400a0fed   mov   rdx, qword [r14 + 0x10]         ; src = record->buf
0x1400a0ff1   call  0x1400ab334                     ; memcpy
```

The `memcpy` length is the unwrapped 32-bit field. Size accounting and copy therefore disagree by exactly
`2^32` bytes whenever the sum wraps.

## Overflow condition

```
out_size = len0 + len1 + record->len + 0x20      (mod 2^32)
len0, len1 <= 0x102
```

Wrapping requires `record->len >= 2^32 - (0x102 + 0x102 + 0x20)`, i.e. `record->len >= 0xFFFFFDDC`.

With both optional strings absent (`len0 = len1 = 0`) and `record->len = 0xFFFFFFE0`:

```
out_size = 0 + 0 + 0xFFFFFFE0 + 0x20 = 0x100000000  ->  0x00000000
```

`compute_record_size` returns **success** with a computed size of **zero** for a record that requires
4 GiB + 0x20 bytes to serialize. `pack_record_fields` then copies `0xFFFFFFE0` bytes.

### Dynamic confirmation on the shipped code

`poc/emulate_compute_record_size.py` lifts the real bytes of `compute_record_size` and its helper out of
the binary and executes them in a Unicorn x86-64 emulator with a synthetic record. No Windows component is
involved. Observed output (`str_a = str_b = NULL`):

```
  record->len    returns    *out_size    bytes pack_record_fields copies
  ------------------------------------------------------------------------------
  0x00000100     TRUE       0x00000120   288
  0x7FFFFFFF     TRUE       0x8000001F   2147483679
  0xFFFFFFDF     TRUE       0xFFFFFFFF   4294967295
  0xFFFFFFE0     TRUE       0x00000000   4294967296    <== WRAPPED, undersized by 4294967296
  0xFFFFFFF0     TRUE       0x00000010   4294967312    <== WRAPPED, undersized by 4294967296
  0xFFFFFFFF     TRUE       0x0000001F   4294967327    <== WRAPPED, undersized by 4294967296

  Controls on the string fields (get_wide_string_byte_size cap = 0x80 chars):
    str_a = 0x80 chars (at the cap)  -> returns TRUE  *out_size = 0x00000122 (0x20 + 0x102)
    str_a = 0x81 chars (over cap)    -> returns FALSE *out_size = 0x00000000  (rejected)
```

The function **returns success** while reporting a size of `0` for a record that requires 4 GiB to
serialize. The controls confirm the string fields are genuinely capped, so the blob length is the only
input that can drive the wrap.

`poc/ctx_size_model.c` reproduces the same arithmetic as readable C, and additionally models the caller's
overflow guard to show that the guard accepts the already-wrapped value.

## Reachability / trust boundary

The record crosses an RPC trust boundary. Chain, bottom-up:

```
func_1400a31e0   (LRPC server stub, dispatch table index 0, context type = 2)
  -> func_1400a2e2c        (RpcImpersonateClient / I_RpcBindingInqLocalClientPID)
    -> start_async_call_with_timer      0x1400a12c4
      -> capture_security_context       0x1400a1ec0      (switch on context type; 2 -> below)
        -> func_1400a1fd4               0x1400a1fd4      (size computation + HeapAlloc)
          -> compute_record_size        0x1400a102c      (DEFECT)
          -> pack_record_fields         0x1400a0f30      (oversized memcpy)
```

The two attacker-supplied records are `param_5[0xC]` and `param_5[0xD]` — fields of a 0x70-byte structure
passed as parameter 2 of the method.

**Interface registration** (`start_secure_desktop_lrpc_server`):

```c
RpcServerUseProtseqW(L"ncalrpc", 10, NULL);
RpcServerRegisterIfEx(&iface_12e65dd8, NULL, NULL, 0x28, 1234, func_1400a2ba0);
RpcServerInqBindings(&bindings);
/* object UUID = 52EF130C-08FD-4388-86B3-6EDF<SessionId:08X> */
RpcEpRegisterW(&iface_12e65dd8, bindings, &uuid_vector, annotation);
```

- Transport `ncalrpc`, dynamic endpoint, **registered with the endpoint mapper**, so it is discoverable by
  any client that knows the interface UUID and the session-derived object UUID.
- Flags `0x28` = `RPC_IF_ALLOW_SECURE_ONLY | RPC_IF_ALLOW_LOCAL_ONLY`.

**Security callback** `func_1400a2ba0` at `0x1400a2ba0`:

1. `I_RpcBindingIsClientLocal` — caller must be local.
2. `RpcImpersonateClient` + `NtOpenThreadToken`.
3. `NtQueryInformationToken(token, TokenSessionId /* 12 */, &sid, 4, &len)`.
4. Allows the call only if `sid == *(int*)(g_state + 0x2C0)` — winlogon's own session id.

This is a **locality + session** check, not a privilege check. Any process running in the interactive
session, including an unelevated standard user, satisfies it.

For contrast, winlogon's *other* LRPC interface (`WMsgKRpc`, `76f226c3-…`) gates on
`RPC_CALL_ATTRIBUTES_V2_W.KernelModeCaller` and rejects all user-mode callers. This interface has no such
restriction.

## Why the length is not otherwise bounded

Extracted from winlogon's own NDR type format string (`MIDL_STUB_DESC.pFormatTypes = 0x1400c57d2`), the
record and its blob are described as:

```
1b 00 01 00 19 00 18 00 00 00 02 5b     FC_CARRAY, align 1, elem size 1,
                                        conformance: ULONG at struct offset 0x18, element FC_BYTE
1a 03 20 00 00 00 08 00 36 36 36 08 0d 5b
                                        FC_BOGUS_STRUCT, align 8, size 0x20,
                                        members: ptr, ptr, ptr, long, long
```

- The blob's `size_is()` is the **same** ULONG the vulnerable arithmetic consumes.
- Scanning the entire 352-byte type format string for `FC_RANGE (0xB7)` yields **zero** occurrences — there
  is no `[range()]` attribute anywhere in the interface.
- `MIDL_STUB_DESC.fCheckBounds = 1`.

So the only thing standing between a caller and the overflow is the RPC runtime's willingness to unmarshal
a conformant array with a ~4.29e9 element count.

## Impact

If the wrapped size is reached, winlogon — a SYSTEM-integrity **critical** process — performs a `memcpy` of
up to 4 GiB into a heap block sized 0 to 0x223 bytes. Realistically this corrupts the heap and faults
almost immediately; termination of winlogon triggers `CRITICAL_PROCESS_DIED` and a machine bugcheck.

Controlled exploitation is **not** demonstrated and I do not claim it. The copy length is not attacker-
truncatable, so this reads as memory corruption / denial of service rather than a controllable write
primitive.

## Exploitability assessment (stated plainly)

I want to be straightforward about the bar here, because it determines whether this is worth servicing:

- Triggering the wrap requires the RPC runtime to successfully unmarshal a conformant byte array of
  roughly **4.29 billion elements**, which means the client must actually transmit ~4 GiB over ALPC and
  winlogon must allocate it.
- I have **not** established that the RPC/NDR runtime permits a conformant array of that size. Several NDR
  paths compute sizes with signed 32-bit arithmetic and may reject counts above `0x7FFFFFFF` before the
  server stub runs. If so, the defect is unreachable in practice on current Windows and this is a
  code-hardening issue only.
- PoC `trigger_harness.c` is written specifically to answer that question empirically by sweeping the
  conformance value and reporting where the runtime starts refusing.

The defect itself — an unchecked accumulation feeding an allocation, sitting inside a function whose every
sibling addition is checked — is real and confirmed regardless of the outcome of that experiment.

## Suggested fix

Make `compute_record_size` reject overflow the same way `func_1400a1fd4` already does, e.g. via
`ULongAdd`/`SizeTAdd` from `intsafe.h`, and/or add an explicit `[range(0, N)]` to the blob length in the
IDL so the NDR engine rejects absurd lengths at the boundary.

## Included proof-of-concept material

| File | Risk | What it shows |
|---|---|---|
| `poc/emulate_compute_record_size.py` | none | **Executes the real shipped bytes** of `compute_record_size` under emulation and observes the wrap directly |
| `poc/ctx_size_model.c` | none | Readable C model of the same arithmetic, plus the caller's overflow guard accepting the wrapped value |

Build and expected output are in `poc/README.md`.

No live attack client against winlogon is included. Reaching the defect means driving a ~4 GiB conformant
array into a critical SYSTEM process whose death bugchecks the machine, and the reachability and bounding
claims in this report are established from the binary itself — the endpoint registration, the security
callback's exact checks, and winlogon's own NDR conformance descriptor — rather than from a black-box probe.
The one genuinely open question (whether the NDR runtime will unmarshal a conformant array of ~4.29e9
elements at all) is answerable far more definitively inside the RPC runtime source than from outside it, and
is flagged as such under *Exploitability assessment* above.

## Discovery method

Found by static analysis: the binary was decompiled, the candidate reported by a source-level SAST pass over
the reconstructed C, then every claim re-verified against the shipped binary's disassembly and against
winlogon's own embedded NDR format strings. The sample was never executed during analysis.
