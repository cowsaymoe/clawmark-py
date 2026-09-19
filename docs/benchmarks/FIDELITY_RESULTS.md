# Fidelity and scaling follow-up

Measured on 2026-09-19 on `feature/scalable-reconstruction`. The implementation
preserves native call identities, removes the large Ghidra shared-header blocker,
adds evidence and repair planning, and substantially reduces completed-resume
time. Large exports still contain unresolved decompiler and type problems.

[FIDELITY.md](../guides/FIDELITY.md) documents the workflow.
[FIDELITY_RESULTS.json](FIDELITY_RESULTS.json) records input and implementation
hashes, tool versions, individual measurements, diagnostics, and artifact paths.
The earlier [backend comparison](BACKEND_COMPARISON.md) is retained as the
historical baseline.

## Method

- WSL2 x86-64, Python 3.13.12, GCC 15.2.0, Clang/LLVM 21.1.8, radare2 5.9.7
  with `pdg` casts enabled, and Ghidra 12.1.3 through PyGhidra 3.1.0/JDK 21.
- Forty sequential paired invocations: four x86 source fixtures, five ordinary
  corpus binaries, and the large ARM32 firmware, each cold and resumed with both
  backends. Each case uses a separate cache. The implementation stayed fixed
  throughout this comparison; its hashes were checked again afterward.
- One cold/resume pair per case and backend. These are workstation observations,
  not statistically established speedups. Cold means empty application/native
  caches; operating-system file caches were not flushed.
- `--repair off --no-rename --max-llm-calls 0 --min-function-size 0`, basic evidence,
  and no reconstruction deep-analysis override. Ordinary invocations have a
  480-second outer deadline, the firmware 900 seconds. Native defaults remain
  60 seconds for radare2 transactions, 300 seconds for Ghidra analysis, and
  60 seconds for an individual Ghidra decompilation.
- Separate runs cover eight ARM32/AArch64 source variants, 10,000 synthetic
  functions, and selective evidence/replay. No samples were executed or emulated;
  no model requests or uploads were made.

Clang/LLVM was installed in an isolated local toolchain without upgrading system
packages. This checkout's WSL virtualenv contains launchers for those tools;
the persistent installation is under `~/.local/share/clawmark/toolchains/`.
Other installations can use their package manager or `CLANG_PATH`/`LLVM_BIN_DIR`.

## Known-source accuracy

The x86 fixture contains 17 application functions and 22 direct call/tail-jump
edges established independently using symbols and disassembly. Both backends
now recover all 22 edges in their native call graphs.

| Backend / optimization | Emitted literal edges | With recorded thunk redirection | Selected sink arities | Strictly compiling functions |
|---|---:|---:|---:|---:|
| Ghidra O0 | 22/22 | 22/22 | 8/8 | 12/17 |
| Ghidra O2 | 20/22 | 22/22 | 7/8 | 11/17 |
| radare2 O0 | 22/22 | 22/22 | 8/8 | 5/17 |
| radare2 O2 | 18/22 | 18/22 | 5/8 | 7/17 |

Each row applies to both symbolized and stripped variants. In the earlier
comparison, Ghidra's stripped exports resolved none of these application call
edges because `FUN_...` references did not match emitted definitions. They now
resolve through the address-backed alias registry.

Ghidra's O2 export omits the confirmed `bench_command` import thunk and redirects
its two incoming edges to `system`. The literal score and the redirected score
remain separate. The legacy sink-arity score counts the omitted wrapper as
missing, yielding 7/8; the external calls remain present at its callers. Strict
per-function compilation uses the same independent GCC check as the historical
harness. None of these measurements establishes semantic equivalence.

All eight ARM32/AArch64 variants (O0/O2, symbolized/stripped) emitted **8/8
functions and 7/7 expected direct edges**, with no extra direct edges. Cold times
ranged from 8.0 to 8.3 seconds; every resume reused extraction and preserved source
hashes. These small freestanding fixtures still have type/signature diagnostics,
including indirect-call and global-declaration issues. Their detailed quality
checks remain unknown; call-edge recovery is measured separately.

Negative-control tests use actual Clang ASTs to detect changed call targets,
removed calls, wrong established argument counts/constants, altered memory
offsets/widths, changed return constants, and removed return values. Ambiguous
correspondence and unsupported conversions remain unknown. Argument/memory
negative controls use independently supplied fixture facts; ordinary Ghidra
inference does not automatically become a blocking proof.

## Corpus time and local eligibility

Times are elapsed seconds. “Accepted” means passing the existing local
parse/declaration gate, which tolerates some type diagnostics. It is **not strict
compiler success or measured ZeroPath recall**. All emitted bodies are retained.

| Binary | Ghidra cold / resume | radare2 cold / resume | Ghidra accepted / emitted | radare2 accepted / emitted |
|---|---:|---:|---:|---:|
| `a.out` | 9.49 / 0.97 | 6.58 / 3.73 | 9/9 | 0/8 |
| `libjnap_diagnostics.so` | 8.99 / 0.92 | 6.23 / 3.87 | 7/7 | 0/10 |
| `buried_treasure` | 10.79 / 1.02 | 9.14 / 4.18 | 67/67 | 0/55 |
| `wpa_cli` | 16.05 / 1.27 | 12.64 / 4.07 | 196/196 | 47/208 |
| `arsenal` | 69.83 / 4.03 | 178.33 / 8.24 | 794/999 | 36/875 |
| `wpa_supplicant` | 408.88 / 16.76 | 395.85 / 11.69 | 7,011/7,345 | 0/6,542 |

Ghidra's `arsenal` acceptance increased from 441/999 to 794/999. Its firmware
inventory remains 8,330 functions: 7,345 substantive bodies and 985 recorded
import/linkage exclusions. radare2 discovers a different inventory; these counts
do not establish coverage of every real function in either binary.

The radare2 cast setting exposes `BADSPACEBASE` fragments and unsupported
expressions that previously lacked their casts. This lowers local eligibility
on several samples. The casts retain width/address information, and the pipeline
reports the failures without deleting bodies or inventing equivalent expressions.
The large radare2 run now completes metadata and extraction within the ordinary
native deadlines, unlike the historical interrupted first attempt, but its
shared headers still block individual source checks.

All 20 paired resumes reused completed extraction with **zero decompilations**,
zero provider attempts, and unchanged C/header hashes. Source, quality, evidence,
and target hashes were independently checked for every paired export.

## Large Ghidra firmware

| Measurement | Historical | Current |
|---|---:|---:|
| Emitted bodies | 7,345 | 7,345 |
| Bodies passing the local gate | 0 | 7,011 |
| Cold elapsed time | 327.98 s | 408.88 s |
| Resume elapsed time | 69.96 s | 16.76 s |
| Cold normalization | 65.77 s | 11.86 s |
| Resume normalization | 66.51 s | 6.76 s |

Token-based replacement removes the previous large regex bottleneck. The first
validation/evidence pass now takes 154.09 seconds because the shared headers
allow all 82 source files to reach compiler and AST checking. Previously the
header failure stopped validation almost immediately. Cached validation takes
1.12 seconds on resume. The extra checks therefore increase cold time even while
normalization and completed resumes improve.

The firmware still has **five blocking diagnostics affecting 334 grouped
functions and 26,801 other type diagnostics**. Its quality report records 1,653
property passes, zero confirmed mismatches, and 11,181 unknowns. These are property
counts, not accuracy percentages. The export remains partial and the default
upload gate remains closed.

Evidence and AST processing also increase memory use: the Python parent's peak
RSS is approximately 873 MiB cold and 744 MiB on resume, compared with about
133/154 MiB historically. The largest completed child's cold peak is about
2,081 MiB. These process maxima are not summed process-tree memory. Further
profiling of evidence storage and AST residency is warranted for larger inputs.

## Scaling and workflow checks

The synthetic connected graph exported all **10,000 functions**, including a
336,042-byte body, with real compilation, caching, and publication. It took
69.25 seconds cold and 2.50 seconds resumed. Cold extraction/checkpointing took
50.30 seconds and validation 16.32 seconds; resumed validation took 0.18 seconds.
Source hashes matched and provider attempts remained zero. This measures
orchestration; its fixture backend does not measure decompiler throughput or
provide native evidence for semantic checks.

A real Ghidra CLI test combined `--plan-only --rename`, a configured request
ceiling of 100, an intentionally unavailable provider, and selective evidence
for two functions. It made zero provider attempts, exported two normalized
CFG/P-code packets, and reused both on resume without new native queries.
Independent replay reproduced the quality summary and preserved every export
file. Local upload validation passed for that small project; no upload occurred.

All **75 regression tests**, including native Ghidra integration, passed. The
existing reconstruction invariant suite and Ruff check/format passed as well.
Coverage includes additive SQLite migration, recursive dependency groups,
complete bounded context, compiler/AST invalidation, deadlines and dead sessions,
repair rejection, stale evidence, legacy uploads, and explicit partial handling.

## Reproduction

Run through WSL with the project virtualenv and configured Ghidra/JDK/Clang tools:

```bash
python -m tests.test_reconstructor
CLAWMARK_TEST_GHIDRA=1 python -m unittest \
    tests.test_pipeline tests.test_backends tests.test_comparison tests.test_fidelity

python -m benchmarks.compare_backends test_files/a.out test_files/libjnap_diagnostics.so \
    test_files/buried_treasure samples/wpa_cli test_files/arsenal --trials 1 \
    --large-binary test_files/rootfs_extracted2/usr/sbin/wpa_supplicant \
    --large-timeout 900 --report .clawmark-cache/benchmarks/fidelity-backend-comparison.json

python -m benchmarks.benchmark_fidelity \
    --report .clawmark-cache/benchmarks/cross-target-fidelity.json
python -m benchmarks.benchmark_reconstruction --synthetic-functions 10000 \
    --report .clawmark-cache/benchmarks/fidelity-synthetic.json
```

Remaining work includes faithful lowering of unsupported expressions, parameter
and indirect-call recovery, and measuring actual ZeroPath findings when a scan
is authorized. Extra LLM investigation/review remains deferred as planned.
