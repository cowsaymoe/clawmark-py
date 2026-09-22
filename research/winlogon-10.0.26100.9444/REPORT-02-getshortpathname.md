# winlogon.exe mishandles GetShortPathNameW "buffer too small" return when canonicalizing TEMP/TMP

**Target:** `C:\Windows\System32\winlogon.exe`
**Version:** 10.0.26100.9444 (Windows 11 24H2)
**SHA-256:** `e2fc3b31ce2c45f33c1035549511be8fca08679353e79823f4eca38d99e2ea9f`
**Function:** `func_1400044c0` @ `0x1400044c0`
**Class:** CWE-125 (Out-of-bounds Read) / CWE-170 (Improper Null Termination)
**Severity:** Low — hardening. See *Honest assessment* below.

---

## Summary

While building a user's environment block, `winlogon.exe` canonicalizes the `TEMP` and `TMP` variables
through `GetShortPathNameW`. It treats **only** a return value of zero as failure:

```c
DVar3 = GetShortPathNameW(param_3, local_2028, 0x1000);
if (DVar3 == 0) {
    string_copy_bounded(local_2028, 0x1000, (longlong)param_3);   /* safe fallback */
}
/* ... falls through ... */
iVar2 = RtlInitUnicodeStringEx(&local_2048, local_2028);
```

Per the documented contract, `GetShortPathNameW` also fails when the output buffer is too small — and in
that case it returns the **required size in TCHARs, including the terminating NUL**, which is non-zero and
greater than `cchBuffer`. It does not write the buffer.

`local_2028` is a 4096-`WCHAR` stack buffer. When the required size exceeds `0x1000`, the fallback is
skipped and `RtlInitUnicodeStringEx` is handed a buffer that winlogon never wrote on this path.

### Dynamic confirmation of the API contract

`poc/test_getshortpathname.ps1` calls `GetShortPathNameW` with an undersized buffer pre-filled with a
non-NUL sentinel. Measured on Windows 11 build 26100:

```
"C:\WINDOWS\System32"      cch=4     ret=20    buffer_untouched=True   contains_NUL=False
"C:\WINDOWS\System32"      cch=8     ret=20    buffer_untouched=True   contains_NUL=False
"C:\WINDOWS\System32"      cch=260   ret=19    buffer_untouched=False  contains_NUL=True
"C:\Program Files"         cch=4     ret=12    buffer_untouched=False  contains_NUL=False
"C:\__does_not_exist__\x"  cch=260   ret=0     buffer_untouched=True   contains_NUL=False
```

The first two rows are exactly winlogon's unhandled case: a **non-zero** return that exceeds `cchBuffer`,
with **no NUL terminator anywhere in the buffer**. Row 4 shows the API may also write a partial, still
unterminated result. Row 3 is the success case, and row 5 — a path that does not exist — is the only
failure mode winlogon's `DVar3 == 0` check actually catches, which is plausibly why the missing branch was
never noticed.

## Buffer state on the failing path

Earlier in the same function:

```c
local_2040 = local_2028;          /* UNICODE_STRING.Buffer            */
local_2048 = 0x20000000;          /* Length = 0, MaximumLength = 0x2000 */
RtlQueryEnvironmentVariable_U(*param_1, &local_2038, &local_2048);   /* return ignored */
```

- If the variable already exists in the environment block being built, the query NUL-terminates
  `local_2028` and the consequence is merely that the **stale value is re-committed** instead of the
  canonicalized one — a correctness bug, not a memory-safety one.
- If the variable does not yet exist, `RtlQueryEnvironmentVariable_U` returns
  `STATUS_VARIABLE_NOT_FOUND` and leaves `local_2028` untouched. `RtlInitUnicodeStringEx` then scans
  uninitialized stack for a NUL, up to its own `0xFFFE`-byte ceiling — reading past the 8 KiB buffer, and
  on success committing adjacent winlogon stack bytes as the user's `TEMP`/`TMP` value.

## Reaching a path longer than 4096 characters

Two of the three callers bound the input below the buffer size, so they cannot trigger this:

- `func_140003880` — `ExpandEnvironmentStringsW(..., local_1048, 0x401)` guarded by `DVar3 - 1 < 0x400`,
  so at most 1024 characters.
- `func_140003f20`, first loop — value read into a `0x2000`-byte buffer and hard-truncated with
  `lpData[0xfff] = L'\0'`, so at most 4095 characters.

The `REG_EXPAND_SZ` branch of `func_140003f20` is the exception. When the expansion exceeds `0x1000`
characters it allocates a correspondingly larger heap buffer and passes it on:

```c
if (0x1000 < uVar5) {
    HeapFree(*(HANDLE *)(param_1 + 8), 0, lpMem_00);
    lpMem_00 = HeapAlloc(*(HANDLE *)(param_1 + 8), 8, (ulonglong)uVar5 * 2);
    if (lpMem_00 != (LPCWSTR)0x0)
        expand_environment_string(*local_2c0, lpData, lpMem_00, (short)uVar5);
}
```

`lpMem_00` becomes `param_3` of `func_1400044c0`. Values under `HKCU\Environment` are writable by the
logged-on user.

## End-to-end reproduction (configuration only — no exploit code)

The API-contract half above is confirmed. The following exercises the full winlogon path; it has **not**
been run, because it requires a logoff/logon cycle and should be done on a disposable VM.

1. On a test VM, enable long paths:
   `HKLM\SYSTEM\CurrentControlSet\Control\FileSystem\LongPathsEnabled = 1 (DWORD)`.
2. As a standard user, create a genuinely existing directory tree whose full path exceeds 4096 characters.
   `GetShortPathNameW` resolves real paths only, so the directories must exist.
3. Set `HKCU\Environment\TEMP` to type `REG_EXPAND_SZ` with a value that expands to that path.
4. Log off and log back on.
5. Inspect `TEMP` in a freshly launched process (`Get-ChildItem Env:TEMP`) and compare against the
   configured value.

Expected outcomes:

- `TEMP` holding neither the configured path nor a valid path — indicative of the unterminated-buffer read.
- `TEMP` holding the previous session's value — the benign variant, confirming the missing failure branch.

Attaching a debugger to `winlogon.exe` and breaking on `0x1400044c0 + 0x…` (the `GetShortPathNameW` call
site) gives a direct read of the return value and of `local_2028`, which is the cleanest confirmation.

## Honest assessment

I am reporting this as a hardening issue, not as an exploitable vulnerability, and I would not expect it to
clear a servicing bar on its own:

- The out-of-bounds read requires the target variable to be **absent** from the environment block at that
  point. In a normal logon the system environment block already supplies `TEMP`/`TMP` before per-user
  values are processed, in which case the failure is benign (stale value re-committed).
- It additionally requires long-path support and a real directory tree deeper than 4096 characters.
- The disclosure channel is winlogon stack bytes into the user's own environment — the user is the one who
  triggered it, so the confidentiality gain is limited to whatever happens to be on that stack frame.

What is unambiguous is that the return-value check is wrong against the documented API contract, and the
fix is one line.

## Suggested fix

```c
DVar3 = GetShortPathNameW(param_3, local_2028, 0x1000);
if (DVar3 == 0 || DVar3 >= 0x1000) {
    string_copy_bounded(local_2028, 0x1000, (longlong)param_3);
}
```

## Discovery method

Static analysis only; the sample was never executed. Candidate surfaced by a source-level SAST pass over
decompiled output, then the call-site bounds and the buffer-initialization path were traced in the
disassembly of the shipped binary.
