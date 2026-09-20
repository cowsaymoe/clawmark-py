# WSL reconstruction verification

Measured on 2026-09-20 in the repository's WSL virtualenv, using Ghidra 12.1.3
PUBLIC, PyGhidra 3.1.0, and Clang 21.1.8. The checkout and persistent cache were
on `/mnt/f`. These measurements include real Claude Code naming requests and
repeated static reconstruction of both local samples. No sample was executed
and no ZeroPath upload was performed.

The [measurement snapshot](WSL_RECONSTRUCTION_VERIFICATION.json) records binary
hashes, backend identities, per-run usage, timings, diagnostics, and source checks.
The work was measured on the working tree based on `e7a2a3b`, on
`fix/ghidra-project-paths`.

## Final emitted source

| Sample | Emitted bodies passing the local syntax gate | AI function names | AI local-variable names | Native `main` address |
|---|---:|---:|---:|---|
| `wpa_cli` | 196 / 196 | 177 | 1,068 | `0x402820` |
| `3cxsbc` | 9,916 / 9,916 | 1,696 | 9,984 | `0x543a0` |

The published projects are `output/wpa_cli_reconstructed/` and
`output/3cxsbc_reconstructed/`. Both completed `scan --no-upload` successfully.
Every emitted definition and every recorded renamed local was checked against
the actual C files. Their source hashes match the manifests. Both `main`
functions have named `argc` and `argv` parameters, while retaining the recovered
ABI types and application bodies.

All 193 eligible `wpa_cli` functions have been reviewed. For `3cxsbc`, 1,852 of
9,751 eligible functions have current naming decisions; 7,899 remain unprocessed.
That includes two bodies whose complete naming requests exceed the configured
limits. Their C remains fully exported. Known import thunks account for the
208 exclusions in `wpa_cli` and 936 in `3cxsbc`; there are no recorded substantive
extraction gaps.

## Types and function bodies

| Sample | Starting type/signature diagnostics | Final diagnostics | Blocking syntax errors |
|---|---:|---:|---:|
| `wpa_cli` | 274 | 110 | 0 |
| `3cxsbc` | 32,006 | 14,329 | 0 |

These counts measure compiler diagnostics, not semantic equivalence.
`strict_success` remains false for both projects. The quality checks report
zero confirmed mismatches, with 777 unknown properties in `wpa_cli` and 31,314
in `3cxsbc`. The remaining diagnostics include pointer/integer disagreements,
unresolved aggregate/vector expressions, and variadic argument-list types.
They remain visible in each project's reports.

The changes verified in this sequence were:

- Enable Ghidra's Decompiler Parameter ID analysis by default, with explicit
  configuration overrides preserved. This resolves many caller/callee signature
  disagreements before C export.
- Read ELF startup from the native header and actual load bias. This recovers
  the ARM64 `wpa_cli` application `main` without depending on an x86 calling
  convention or choosing an arbitrary exported symbol.
- Recover return types for native tail wrappers only when all exits reach
  compatible known functions. This affected 5 `wpa_cli` and 175 `3cxsbc` bodies.
  For example, `os_zalloc` now returns the pointer obtained from `calloc`.
- Recover callback declarations when native calls through the same variable
  agree. Native global references retain their recorded storage and extent.
- Bind 32 proven ARM64 input stack-pointer references to the existing symbolic
  frame base. Other registers remain unresolved.
- Resolve 206 imported function references in `3cxsbc` by native address.
  Ghidra's synthetic external block can represent a function as one byte;
  destructors and C callbacks must remain function references. Complete
  qualified names are consumed during normalization.
- Include Ghidra temporary names such as `pvVar1`, `poVar2`, and `pXVar3`, and
  deeper pointer prefixes, in the combined function/local naming batches.
- Preserve completed exports on failed resumes and retain responses from
  already dispatched naming batches on interruption. Naming progress and
  interrupted-invocation metrics now remain observable.

The full 100-attempt naming run exposed an existing C++ destructor export error
after source grouping changed. It initially left one file with a syntax error.
Joining cached source-token addresses to native import thunks fixed that error
without another binary extraction. A real C++ exception fixture now reproduces
and verifies the correction. Source/context changes invalidated some earlier
naming decisions; a single additional batch refreshed ten functions, including
`main`, against the corrected inputs.

## Time and reported usage

Times below are pipeline elapsed time, excluding CLI startup. These are local
end-to-end observations; concurrent work and cache state differ between runs.

| Run | Elapsed | Provider attempts | Provider-reported USD |
|---|---:|---:|---:|
| Initial complete `wpa_cli` naming pass | 597.50 s | 7 | 4.11237 |
| `3cxsbc` naming pass with four workers | 2,143.02 s | 100 | 47.06063 |
| Final corrected-input naming refresh for `3cxsbc` | 190.40 s | 1 | 0.24443 |
| Unchanged `wpa_cli` scan resume | 2.02 s | 0 | 0 |
| Unchanged `3cxsbc` scan resume before the final naming refresh | 53.62 s | 0 | 0 |

The large 100-attempt run spent 1,915.09 seconds in naming. Its initial output
contained 1,778 function names and 11,155 local names, but also the destructor
syntax error described above. The final counts reflect only suggestions whose
complete code and context still match the corrected export.

The unchanged large resume reused all 113 compiler cache entries and spent
2.24 seconds in validation. A corrected export that required fresh compilation
took 203.15 seconds, including 101.13 seconds of validation. Re-exporting native
facts from the already analyzed large Ghidra project took 319.54 seconds;
that separate native-only run took 459.99 seconds overall.

This verification sequence used 131 provider attempts: 15 across the `wpa_cli`
iterations and 116 across the interrupted, full, and final-refresh `3cxsbc` runs.
The CLI reported 64.73550425 USD cumulatively. That figure is provider-reported
usage, not a verified subscription charge. It includes debugging and reruns;
the table above describes individual invocations. Earlier historical baseline
requests are excluded. CLI invocations can include internal model turns.
Raw CLI input-token counts were not treated as total prompt tokens because
prompt-cache creation/read usage is separate.

## Verification and reproduction

The complete suite passed **172 tests**, including **six native Ghidra
integration tests**. Ruff checks, formatting checks, and `git diff --check`
passed. The new regressions cover temporary-variable eligibility, native
parameter configuration, ARM64 entry and stack references, tail returns,
callback types, imported destructor/function references, and interrupted resumes.
A real interrupted `wpa_cli` resume preserved its previous output byte for byte.

These commands were run locally without new model work or uploading:

```bash
source .venv/bin/activate
python clawmark.py scan samples/wpa_cli --resume --max-llm-calls 0 --no-upload
python clawmark.py scan samples/3cxsbc --resume --max-llm-calls 0 --no-upload
```

The large live naming pass used `reconstruct samples/3cxsbc --resume
--llm-workers 4`, retaining the existing 100-attempt limit. The final refresh
used `scan samples/3cxsbc --resume --max-llm-calls 1 --no-upload`.
Naming coverage is still bounded by the request and complete-input limits;
it is reported separately from extraction and syntax coverage.
