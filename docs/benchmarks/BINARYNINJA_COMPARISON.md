# Binary Ninja Personal and Ghidra comparison

This experiment compares ClawMark's Binary Ninja GUI backend with its existing
Ghidra backend on 2026-09-21. It measures the source ClawMark actually exports,
with independent source fixtures for selected accuracy checks. It does not
rank the products' interactive reverse-engineering features.

The [JSON snapshot](BINARYNINJA_COMPARISON.json) contains all **108 invocations**,
measured from **12:19:17 to 13:16:01 UTC**. All 54 cold runs used fresh native
caches; all 54 resumes preserved the source hashes and performed zero
decompilations. Every real input produced identical source and coverage across
its three fresh runs. There were no native extraction failures or provider
attempts. Exit status was zero for 64 invocations; 44 correctly reported
incomplete reconstruction.

Keep **Ghidra as the default for ClawMark reconstruction**. Its current export
has better strict C validity on the x86 fixtures and more usable source on the
large C++ sample. Binary Ninja is useful as an optional source of native facts
and alternative decompilation, including the selected ARM memory-access
checks. The new adapter's C++ lowering and signature recovery still need work
before it can replace Ghidra for this workflow. This conclusion is about these
ClawMark integrations, not an inherent limit of Binary Ninja's analysis.

## Method

- Binary Ninja **6.0.10601 Personal** on Windows, using its Python API through
  the [ClawMark GUI bridge](../guides/BINARYNINJA.md).
- Ghidra **12.1.3**, PyGhidra **3.1.0**, on WSL2. Validation uses Clang **18**;
  the x86 source fixtures use GCC **15.2.0**. Cross-target fixtures use Clang
  and LLD without debug information.
- Intel **i5-13600KF**, 20 logical CPUs, approximately 31.3 GiB available to
  WSL. ClawMark uses Python **3.13.12** in WSL; the Binary Ninja GUI uses its
  bundled Python **3.13.14**. The Windows stdio relay uses Python **3.10.4**.
- Three independent cold/resume pairs per backend for each real binary:
  `test_files/libjnap_diagnostics.so`, `test_files/realloc`, `test_files/a.out`,
  `samples/wpa_cli`, and `samples/3cxsbc`.
- One pair per backend for each trusted x86-64, ARM32, and AArch64 source
  fixture at `-O0`/`-O2`, with symbols and stripped. Neither backend receives
  the original C or oracle names during extraction.
- Runs are sequential with alternating backend order, separate native projects
  and export caches, `--no-rename --repair off --max-llm-calls 0`, and no minimum
  function size. Native analysis has a 300-second deadline and each function
  has 60 seconds; complete invocations have 1,800 seconds, or 3,600 for `3cxsbc`.
- Binary Ninja uses full analysis with its native function-size limit disabled;
  Ghidra enables Decompiler Parameter ID. Effective settings, input hashes,
  tool versions, and implementation hashes are recorded in the JSON snapshot.

Cold means empty native and ClawMark caches, with Binary Ninja's GUI already
running. It does not mean a flushed operating-system cache. Ghidra's cold time
includes starting its JVM; Binary Ninja's includes the Windows relay and shared
filesystem transport. Resume includes deterministic emission, validation, and
reporting. These are workstation workflow timings, not isolated decompiler
throughput. Linux child RSS omits the Windows GUI, so memory figures are not
used to compare the engines.

No samples were executed or emulated, and no model requests or uploads were
made. Strict compiler success, selected property retention, local syntax
acceptance, and binary coverage are reported separately. None establishes
semantic equivalence or ZeroPath finding recall.

## Source fixtures

[comparison_fixture.c](../../benchmarks/fixtures/comparison_fixture.c) has 17
application functions including `main`, 22 independently established direct
application edges, and eight selected library-call argument counts. Pre-strip
symbols and disassembly establish the oracle; entry addresses remain the
identities after stripping.

| x86-64 check | Ghidra O0 | Binary Ninja O0 | Ghidra O2 | Binary Ninja O2 |
|---|---:|---:|---:|---:|
| Application entries recovered | 17/17 | 17/17 | 17/17 | 17/17 |
| Application bodies emitted | 17/17 | 17/17 | 16/17 | 17/17 |
| Native and raw-C direct edges | 22/22 | 22/22 | 22/22 | 22/22 |
| Direct edges in emitted C | 22/22 | 22/22 | 20/22 | 22/22 |
| Selected library calls with expected arity | 8/8 | 8/8 | 7/8 | 8/8 |
| Functions passing strict Clang checks | 14/17 | 11/17 | 14/17 | 8/17 |

These results are identical with and without symbols. Strict checks compile
each application function with its export headers and target ABI, using
`-fsyntax-only`; nothing is linked or run. A missing body fails that check.
This differs from the ordinary local gate, which tolerates some type
diagnostics and assigns syntax failures to whole translation units.

Ghidra classifies the optimized `bench_command` wrapper as an import thunk.
The export redirects its callers to the imported function, accounting for
the two missing literal edges; counting recorded thunk redirections restores
22/22. This is retained separately from the literal edge score. Binary Ninja
keeps the wrapper, but has more unresolved pointer and callback signatures.

[fidelity_fixture.c](../../benchmarks/fixtures/fidelity_fixture.c) adds eight
freestanding ARM32/AArch64 variants. Each has eight expected functions, seven
direct edges, and 14 selected property checks: constant return, three memory
offset/width checks, signed and unsigned comparisons, callback arity, and seven
entry-call arities. Unsupported expressions or invalid function ASTs produce
unknowns rather than passes. These checks do not establish whole-function
correctness.

| Cross-target checks, retained / changed / unknown | Ghidra | Binary Ninja |
|---|---:|---:|
| ARM32 O0 | 4 / 0 / 10 | 6 / 0 / 8 |
| ARM32 O2 | 4 / 0 / 10 | 6 / 0 / 8 |
| AArch64 O0 | 4 / 0 / 10 | 5 / 0 / 9 |
| AArch64 O2 | 4 / 0 / 10 | 5 / 0 / 9 |

Symbol-bearing and stripped results agree. Both backends emit all eight
functions in every variant. Binary Ninja retains the selected memory
offset/width appearances; Ghidra often represents these pointers as integer
addresses, which the narrow pointer checker leaves unknown. Ghidra has a valid
zero-argument callback call; Binary Ninja's inferred integer callback type
prevents that function from producing a valid AST. Both have an invalid entry
function, leaving its seven arity checks unknown. Binary Ninja's additional
AArch64 constant-return unknown is a scorer limitation: the constant evaluator
does not fold the ABI-sized `long` conversion, although the export says
`return 7`.

Ghidra retains seven direct edges in the cross-target exports; Binary Ninja
retains six because its native pure-call optimization substitutes `7` for the
direct `constant_value()` call. An absent literal edge alone is not proof of
lost behavior. Neither the absence of changed checks nor the native quality
report's absence of confirmed mismatches resolves the unknowns.

The measured adapter explicitly enables cast display; Binary Ninja's default
display otherwise omits casts needed to express the native access widths in
C. It also preserves signed comparison literals through exact native
expression-token bindings when HLIL and MLIL agree. Raw native text and the
inferred binding remain in the cache. Earlier setup probes exposed these
issues and are excluded from the final timed comparison.

## Real-binary interpretation

These counts are identical across the three fresh runs and their resumes.
"Accepted" means the local syntax/declaration gate, which permits some type
diagnostics. It does not mean strict compiler success.

| Input | Ghidra accepted / emitted | Binary Ninja accepted / emitted | Ghidra type diagnostics | Binary Ninja type diagnostics |
|---|---:|---:|---:|---:|
| `libjnap_diagnostics.so` | 7 / 7 | 0 / 9 | 1 | 7 |
| `realloc` | 20 / 20 | 19 / 31 | 2 | 24 |
| `a.out` | 9 / 9 | 8 / 17 | 1 | 5 |
| `wpa_cli` | 196 / 196 | 261 / 361 | 109 | 635 |
| `3cxsbc` | 7,442 / 9,916 | 0 / 8,187 | 13,707 | 514 (headers only) |

Body counts are relative to each backend's own function boundaries and import
thunk classifications. They are not an independent count of the real functions
in these samples. One syntax error can also block an entire source group, so a
zero accepted-body count does not mean that every exported function is bad.

For example, on `wpa_cli` each pair accepts 196/196 Ghidra bodies and
261/361 Binary Ninja bodies. The native bytes attributed to accepted bodies are
30,564 and 18,112 respectively. The larger accepted body count therefore does
not imply larger accepted code coverage. The native inventories differ too:
404 discovered functions with 208 exclusions for Ghidra, versus 464 with 103
exclusions for Binary Ninja. Neither inventory establishes complete binary
coverage without an independent oracle.

Binary Ninja leaves unknown-jump markers in native Pseudo C for the three
small samples. ClawMark retains those unresolved operations and reports their
syntax failures. Other diagnostics include unresolved globals, pointer/integer
types, and callback signatures. The ordinary gate permits some type-only
diagnostics; passing it is not a strict native build or a measured scanner
result.

On each `3cxsbc` pair, Ghidra emits 9,916 bodies and accepts 7,442;
25 source files fail syntax checks and 13,707 type/signature diagnostics
remain. Binary Ninja emits 8,187 bodies, but shared-header errors prevent any
source acceptance. Its header still contains unsupported C++ class/reference
and inheritance declarations. These forms need C representations that preserve
their recorded layouts and reference behavior.
Binary Ninja's 514 reported type diagnostics are not comparable to Ghidra's
body diagnostic count: failed header preflight prevents body validation.
Timings consequently include different amounts of validation work: in the first
pair the validation stage takes about 80 seconds for Ghidra and 1.3 seconds
for Binary Ninja.

Both large-sample exports are incomplete with model work disabled. The source
and coverage reports remain available, and the usual scan/upload gates are
unchanged. Future comparison work should first improve native C++ type lowering,
callback signatures, and unresolved control-flow exports, then repeat the same
corpus.

## Elapsed time

Cells show the median of three runs, followed by the minimum and maximum in
parentheses. Native analysis, extraction, emission, validation, and reporting
are included. The host and validation-work differences described above apply.

| Input | Ghidra cold, s | Binary Ninja cold, s | Ghidra resume, s | Binary Ninja resume, s |
|---|---:|---:|---:|---:|
| `libjnap_diagnostics.so` | 12.85 (12.50–15.44) | 5.98 (5.33–9.09) | 3.07 (2.72–4.17) | 3.57 (3.42–4.73) |
| `realloc` | 15.30 (13.11–17.01) | 6.03 (4.27–7.04) | 3.12 (2.92–4.37) | 3.62 (3.27–5.43) |
| `a.out` | 14.35 (13.14–16.00) | 7.84 (6.78–9.19) | 3.73 (3.12–3.97) | 3.98 (3.08–4.58) |
| `wpa_cli` | 23.03 (20.36–25.88) | 20.86 (15.70–22.82) | 3.57 (3.12–5.28) | 3.87 (3.77–7.33) |
| `3cxsbc` | 422.16 (392.54–439.38) | 385.99 (379.12–388.27) | 26.48 (25.38–26.63) | 43.37 (42.62–43.68) |

Binary Ninja starts and exports the smaller inputs faster in this setup;
Ghidra has lower median resume times. Both large outputs are partial, and
Binary Ninja's failed shared header skips body validation. These timings
therefore do not compare equally complete reconstructions.

## Implementation checks

The full offline suite passed: **204 tests, seven optional integration tests
skipped**. A separate **30-test** targeted run passed, including the live
Binary Ninja GUI test for extraction, source-token handling, pointer casts,
and BNDB reuse. Ruff formatting and lint checks passed. The comparison also
verified that application code, measurement code, and input hashes stayed fixed.

## Reproduction

Install and start the [GUI bridge](../guides/BINARYNINJA.md), then run:

```bash
python -m benchmarks.compare_backends \
  test_files/libjnap_diagnostics.so test_files/realloc test_files/a.out \
  samples/wpa_cli --large-binary samples/3cxsbc \
  --backends ghidra binaryninja --trials 3 --cross-fixtures \
  --analysis-timeout 300 --decompile-timeout 60 \
  --timeout 1800 --large-timeout 3600 \
  --report .clawmark-cache/benchmarks/binaryninja-comparison.json
```

The [benchmark guide](../../benchmarks/README.md) describes the harness. Native
projects, immutable raw source, evidence, diagnostics, and emitted projects
remain under the local run paths recorded in the snapshot. Absolute paths and
hashes identify the measured run; these artifacts are not needed to use the
backend.
