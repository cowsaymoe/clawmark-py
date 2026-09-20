# Native recovery and real naming verification

For the subsequent runs on both `3cxsbc` and ARM64 `wpa_cli`, see the
[WSL reconstruction verification](WSL_RECONSTRUCTION_VERIFICATION.md). The
measurements below retain their original baseline and scope.

Measured on 2026-09-20 using the local `samples/3cxsbc` ELF, SHA-256
`11da5f8754e0f564a0dbeda50c9a030bc7d09f383e4f8f6f8aba86c0adff5e83`.
The toolchain was Ghidra 12.1.3, PyGhidra 3.1.0, and Clang 21 on WSL, with the
checkout and cache under `/mnt/f`. All binary inspection and compiler checks
were static. No sample was executed and no ZeroPath upload was performed.
The [measurement snapshot](NATIVE_RECOVERY.json) retains the counts and reported
usage from the baseline, native recovery, and final cached verification.

## C export

| Measurement | Before native recovery | After native recovery |
|---|---:|---:|
| Discovered functions | 10,852 | 10,852 |
| Emitted functions | 9,916 | 9,916 |
| Functions passing the local syntax gate | 9,916 | 9,916 |
| Remaining compiler type diagnostics | 36,506 | 32,008 |
| Recovered `main` role | None | `0x543a0` |
| Validation stage | 424.06 s | 183.25 s |

The startup address is now `0x5be60`. The previous export selected a data export
at `0x2657e0` from Ghidra's external-entry iterator. Recovery binds the first
argument of the native `__libc_start_main` call to the application function and
preserves its decompiled body and ABI types. File grouping keeps that function
in `src/main.c`, including when its connected component requires many files.

The native pass supplied 2,655 callback cast bindings and 7,332 typed global
reference bindings. Global views use exported byte storage with matching native
addresses/extents; unavailable storage remains external. A seven-byte undefined
global retains seven bytes of storage, without widening it to an eight-byte
integer. Compile-time extent checks reject a C type whose size disagrees with
the recorded native storage. These transformations require no model requests.

There are 4,498 fewer type diagnostics. This is a compiler diagnostic comparison,
not a semantic-equivalence score. The largest remaining classes include missing
call arguments and pointer/integer disagreements between callers and callees.
Their operations and uncertain types remain visible. `strict_success` remains
false. Both validation runs rebuilt compiler/source evidence after header changes;
the timing difference includes fewer diagnostics and cached diagnostic-path
resolution, and is not an isolated microbenchmark of either change.

The one-time native re-export reused the analyzed Ghidra project and took
325.93 seconds, with no failed function extractions. The subsequent validation
run reused the completed extraction in 1.55 seconds.

## Real Claude CLI request

After login, the remaining naming failure was an invalid configured model ID:
`claude-fable-5.1`. Correcting it to `claude-fable-5-1` allowed a real combined
naming batch to complete. Invalid or inaccessible models now stop after one
attempt with a safe `AI_MODEL` hint, including when the CLI returns a structured
error with exit status zero. See the [model reference](https://code.claude.com/docs/en/model-config).

The first bounded verification used one CLI request for 41 complete functions.
It applied 37 function names and 124 local-variable names in 114.81 seconds.
The CLI reported `total_cost_usd` of 0.39380375; this is provider-reported usage,
not a verified charge to the subscription account. The CLI recorded its own
fallback from the requested model to `claude-opus-4-8`. ClawMark did not select
that fallback or alter the configured model.

Native source changes invalidated 11 of those 41 naming decisions because their
complete inputs changed. The zero-call native verification reused 30 decisions,
applying 27 function names and 85 variable names. This preserves the rule that
cached suggestions only apply to the code/context they reviewed. It does not
represent a complete naming pass over the binary; pending names remain listed
separately from extraction coverage.

A second bounded request reviewed 33 functions, prioritizing `main`. Combined
with the reusable decisions, the export contains 57 AI function names and 207
local-variable names across 63 reviewed functions. The recovered `main` now has
names including `argc`, `argv`, `exit_code`, and `stack_canary`, while retaining
its ABI types and byte arithmetic. There are 9,688 eligible functions still
awaiting review. This request reported 0.98816 USD and the naming stage took
109.67 seconds including cache lookup/planning. The two live requests reported
1.38196375 USD in total; no further naming requests were used for validation.

After this batch and main-file regrouping, validation retained 32,006 type
diagnostics, zero syntax errors, and complete extraction coverage. It took
178.25 seconds. These source checks do not establish the semantic accuracy of
the model's suggested names.

Draft emission now uses the system temporary directory, while native extraction
and model decisions remain in the configured persistent cache. An unchanged
export is emitted once. This avoids an observed Windows drive-mount permission
error during redundant draft regeneration; final publication still uses the
existing output checkpoint and manual-edit protection.

The final published export passed 26 native storage-size checks, retained all
9,916 function bodies, and reused all 63 current naming decisions with zero
provider attempts. Its validation stage took 168.35 seconds and the full cached
reconstruction took 210.87 seconds. The quality report recorded zero confirmed
mismatches and retains unknown properties separately.

Continue naming with the existing budget and cache:

```bash
python clawmark.py reconstruct samples/3cxsbc --resume
```

The command does not upload the project. See the [naming guide](../guides/NAMING.md)
for batch limits, CLI configuration, and retained type-recovery limitations.

## Regression checks

The 157-test discovery suite passed with five optional native tests skipped.
Those five native Ghidra tests also passed separately. They cover real callback
and qualified-global exports, linked ELF addresses, unknown byte-table extents,
C++ names, and project reuse/locking. Offline regressions cover native startup
proof, ambiguous candidates, ABI preservation, main-file grouping, seven-byte
storage, shared global storage, model-error handling, naming budgets/cache reuse,
and repeated diagnostic-path lookups. Ruff formatting and lint checks passed.
