# radare2 and headless Ghidra comparison

This experiment compares the implemented ClawMark backends on
`feature/scalable-reconstruction`. It uses known-source fixtures for accuracy
checks and existing binaries for elapsed time, memory, and export coverage.
The core implementation stayed fixed throughout the timed comparison on
2026-09-19 UTC.

The measured results favor headless Ghidra as the basis for bulk reconstruction:
it is faster on `arsenal` and retains more useful type/argument information in
the source fixture. radare2 starts faster on the small samples and uses less
memory. Neither measured export passes local validation on the larger firmware
binary. The integration and declaration problems below remain follow-up work.

After reviewing these results on 2026-09-19, the user selected Ghidra/PyGhidra as
the default for `reconstruct` and `scan`. radare2 remains an explicit option.
This decision does not imply coverage parity or resolve the defects recorded
here. The measurements and implementation hashes in the JSON snapshot describe
the comparison before the default change; the paired harness now passes
`--backend` for both tools so it does not depend on the CLI default.

## What was measured

- radare2 5.9.7 with its `pdg` decompiler, versus Ghidra 12.1.3 through
  PyGhidra 3.1.0, JPype 1.5.2, and JDK 21.
- WSL2 x86-64, Intel i5-13600KF, 20 visible logical CPUs, approximately
  31.3 GiB visible to WSL, Python 3.13.12, and GCC 15.2.0.
- Sequential runs, separate empty caches and output directories, alternating
  backend order, and three cold/resume pairs per ordinary corpus binary.
  The larger firmware binary and each source fixture use one pair per backend.
- `--repair off --no-rename --max-llm-calls 0 --min-function-size 0`.
  Reconstruction deep analysis is disabled; Ghidra uses its default analysis
  options. Each ordinary invocation has a 480-second deadline, with 600 seconds
  for the larger binary. Native analysis/decompilation deadlines are also
  recorded in the JSON report.
- Cold means an empty ClawMark cache and Ghidra project, not a flushed operating
  system file cache. Resume includes startup, deterministic re-emission,
  validation, and reporting. It is not just the time to read a cached file.

`pdg` already embeds Ghidra's native decompiler. This comparison therefore
includes the differences in analysis, type information, configuration, and
ClawMark's adapters, rather than comparing unrelated decompiler algorithms.
See the [r2ghidra documentation](https://github.com/radareorg/r2ghidra).

No model requests or uploads were made. Samples were never executed or
emulated. This experiment does not measure ZeroPath finding recall or prove
semantic equivalence.

## Speed, memory, and current export coverage

The table shows median elapsed seconds from three independent cold/resume pairs.
Parentheses show the minimum and maximum cold times. These are workstation
observations, with noticeable variance, not throughput guarantees.

| Binary | radare2 cold, s | Ghidra cold, s | radare2 cache resume, s | Ghidra cache resume, s |
|---|---:|---:|---:|---:|
| `a.out` | 5.73 (5.63-6.18) | 9.89 (8.59-10.95) | 3.78 | 1.07 |
| `libjnap_diagnostics.so` | 5.83 (5.53-5.98) | 9.69 (8.39-10.75) | 3.78 | 0.92 |
| `buried_treasure` | 8.54 (7.83-8.94) | 12.05 (9.54-12.40) | 4.48 | 1.07 |
| `wpa_cli` | 12.45 (12.30-13.25) | 17.26 (14.05-17.86) | 4.23 | 1.47 |
| `arsenal` | 176.54 (169.44-236.58) | 78.53 (57.76-80.84) | 8.29 | 5.68 |

The ratio of median cold times on `arsenal` is 2.25 in Ghidra's favor. Ghidra is
faster in all three paired trials, but both backends produce partial exports.
The larger `wpa_supplicant` case has a different failure/recovery path and is
reported separately below.

| Binary | radare2: accepted / emitted bodies | Ghidra: accepted / emitted bodies |
|---|---:|---:|
| `a.out`, x86-64, 30,704 B | 8 / 8 | 9 / 9 |
| `libjnap_diagnostics.so`, ARM32, 11,988 B | 10 / 10 | 7 / 7 |
| `buried_treasure`, x86-64, 384,144 B | 55 / 55 | 67 / 67 |
| `wpa_cli`, AArch64, 85,336 B | 208 / 208 | 196 / 196 |
| `arsenal`, AArch64, 691,832 B | 458 / 875 | 441 / 999 |

"Accepted" here means passing ClawMark's existing local syntax/declaration gate,
which tolerates some type errors. It is not strict compiler success or measured
ZeroPath coverage. Native function boundaries and import-thunk inventories
differ; these body counts cannot establish which backend found all real code.
Each backend's source/header hashes and coverage counts are identical across its
three fresh runs, and all ordinary-corpus resumes reuse completed extraction.

On `arsenal`, maximum observed largest-child peak RSS is 277.7 MiB for radare2
and 2,138.4 MiB for Ghidra. The large Ghidra firmware run reaches 2,184.0 MiB;
radare2's successful extraction continuation reaches 713.1 MiB. These Linux
`getrusage` figures are maxima for completed children, not summed process-tree
memory. They do not imply a fixed memory multiplier for other binaries.

## Source-based accuracy checks

[comparison_fixture.c](../../benchmarks/fixtures/comparison_fixture.c) contains 16 application functions
and `main`: bounded and unbounded copies, format strings, allocation overflow,
use after free, a command sink, indexed writes, signed/unsigned comparisons,
struct accesses, a loop, indirect calls, and a dispatcher. It is compiled at
`-O0` and `-O2`, without debug information, and each binary is also tested after
stripping its symbols. Backends receive only the binary.

The original ELF symbols establish function addresses. Disassembly establishes
22 direct application call/tail-jump edges and confirms that the compiler kept
the eight selected library calls. These are independent of either decompiler's
function names. Results below are identical between symbol-bearing and stripped
versions unless shown separately.

| Check | radare2, `-O0` | Ghidra, `-O0` | radare2, `-O2` | Ghidra, `-O2` |
|---|---:|---:|---:|---:|
| Recovered application entry addresses | 17/17 | 17/17 | 17/17 | 17/17 |
| Application bodies emitted | 17/17 | 17/17 | 17/17 | 16/17 |
| Direct edges in original decompiler text | 22/22 | 22/22 | 18/22 | 22/22 |
| Selected library calls with expected argument count in export | 8/8 | 8/8 | 5/8 | 7/8 |
| Functions passing strict GCC checks with export headers | 3/17 | 12/17 | 6/17 | 11/17 |

Strict GCC means a zero exit status from `gcc -std=gnu17 -fsyntax-only -w` for
each function and its unchanged export headers. ClawMark's current local gate
accepts some type diagnostics and passes all four fixture variants with both
backends. These two measures must not be conflated. Correct call arity also
does not establish correct argument values, data flow, or return values.

Ghidra excludes the optimized `bench_command` wrapper as an import trampoline.
Its missing body counts against the source oracle; the decompiler can still
name it at call sites. Radare's four missing optimized direct edges occur where
`pdg` expands tail-called bodies into the dispatcher. A missing direct edge in
text is not by itself proof of missing behavior.

The stripped fixture contains 23 symbol-confirmed `.text` entries including
runtime helpers. Ghidra recovers 23; radare2 recovers 21. The two missing radare2
entries are runtime helpers, not the 17 application functions above.

## Problems exposed by the accuracy tests

1. **Ghidra export aliases break calls in stripped binaries.** Original
   decompiler text retains all 22 application edges. Exported definitions become
   `func_0040...`, but calls remain `FUN_0040...`, so zero of the 22 calls resolve
   to the corresponding emitted definition. Symbol-bearing exports retain
   22/22 at `-O0` and 20/22 at `-O2`; the latter loses the excluded command
   wrapper's two incoming edges. This is a ClawMark integration problem.
2. **The radare2 call-graph adapter returns no application edges.** The current
   adapter expects `callrefs` inside `aflj`/`afij`. The installed radare2 exposes
   calls through `axffj`, including `CALL` records with target field `ref`.
   The original and emitted C still contain calls. This is an adapter problem,
   not evidence that radare2 cannot recover a call graph. On `wpa_supplicant`,
   the metadata deadline kills radare2 during this per-function query loop.
   The adapter continues after process termination and caches partial metadata;
   all 6,542 subsequent body attempts fail in that cold run.
3. **The current radare2 configuration suppresses required casts.** For
   `bench_record_update`, `pdg` emits 64-bit writes where the source writes
   32 bits at byte offset 8 and 8 bits at byte offset 16. It reads
   `*(param_1 + 0xc)` through an `int64_t *`, meaning byte offset 96 instead of
   a byte at offset 12. Ghidra preserves these widths and offsets. Both C
   functions pass GCC. The installed r2ghidra source defaults
   `r2ghidra.casts` to false, which must be accounted for before treating this
   as an inherent backend limitation.
4. **Optimized argument and return recovery needs further work.** Radare2
   emits `(*printf)()`, `free()`, and `(*system)()` for three fixture functions
   whose machine code supplies arguments. Both backends lose return values in
   several wrappers, including `return malloc(count * width)` and the indirect
   callback wrapper. Ghidra keeps more argument and type information in the
   tested configuration, but its output is not source-equivalent.
5. **Some native expressions remain invalid C.** Both backends express an
   overflow test using synthetic 128-bit array fields and array multiplication.
   Ghidra also emits an invalid array cast during local initialization. These
   require evidence-preserving lowering or explicit unresolved status.
6. **Target and host declarations conflict on the larger ARM32 sample.**
   Ghidra emits 7,345 bodies for `wpa_supplicant`, but `include/types.h` has
   12 blocking diagnostics. Recovered definitions such as `__nlink_t` and
   `ssize_t` conflict with the host's standard headers; `bio_info_cb` is missing,
   and several imported prototypes conflict with host declarations. Header
   validation stops before checking any source files, so all 7,345 functions
   remain unresolved. Removing individual diagnostics without preserving the
   target ABI would not establish correct C.

These observations support separate quality gates for address coverage,
internal call linkage, access widths/offsets, argument and return flow, and
compiler validity. A single percentage called "accuracy" would hide important
failures.

## Configuration sensitivity

After the paired timing runs, [probe_backend_options.py](../../benchmarks/probe_backend_options.py)
repeated all four source-fixture variants with isolated configuration changes.
The core implementation remained unchanged. These probes measure accuracy
effects; their in-process runtimes are not included in the timing table.

| Setting | Strict GCC passes, `-O0` | Strict GCC passes, `-O2` | Observed effect |
|---|---:|---:|---|
| radare2, current defaults | 3/17 | 6/17 | Required casts suppressed |
| radare2, `r2ghidra.casts=true` | 5/17 | 7/17 | Correct widths/offsets restored in the struct fixture |
| Ghidra, current defaults | 12/17 | 11/17 | Remaining prototype and C-lowering errors |
| Ghidra, `Decompiler Parameter ID=true` | 12/17 | 11/17 | No improvement in these pass counts; wrapper return losses remain |

Symbols and stripped versions have the same pass counts. Enabling radare2 casts
does not fix its three missing optimized call arguments. Enabling Ghidra's
parameter analysis does not fix ClawMark's stripped-call aliases or omitted
command trampoline. This identifies a useful radare2 configuration change while
avoiding a claim that more native analysis automatically fixes exported C.

## Large-binary processing bottlenecks

The 3,279,544-byte ARM32 `wpa_supplicant` extends the experiment beyond the
earlier sub-megabyte samples. Its SHA-256 is
`8572cd13adee0c086e8bcf214596be7578a454b5ec057ee4b69ee732c9866a95`.

Ghidra's cold invocation takes 327.978 seconds and emits 7,345 bodies. Extraction
accounts for 258.862 seconds, including 99.221 seconds of native analysis.
ClawMark normalization takes another 65.772 seconds. Header validation then
blocks the whole export, as described above; source files are not checked.

The Ghidra resume takes 69.958 seconds with a completed extraction-cache hit and
zero decompilations. Normalization still takes 66.506 seconds. This exposes a
substantial Python-side bottleneck that switching native backends alone cannot
remove. Source/header hashes remain unchanged on resume.

A separate `cProfile` run confirms the bottleneck: 62.818 seconds accumulate in
`apply_global_renames`, with 57.069 seconds spent inside regex substitutions.
The profiler records 83.808 seconds, so these profile times must not replace the
uninstrumented timings above. The next performance target is efficient
matching of native global aliases, including unusual symbol spellings, while
preserving C/header hashes. There are no new decompilations or model calls in
this profile, and source/header hashes are unchanged.

Radare2's initial invocation stops with zero emitted bodies after 90.723 seconds.
That number is time to an incomplete result, not a faster reconstruction. Its
metadata phase has a 60-second deadline, whereas Ghidra's native analysis has a
300-second deadline; these are the current backend settings, not equal-work
limits. Any subsequent radare2 attempt that performs new decompilations must be
classified as continuing extraction, not as a completed-cache resume.

That radare2 continuation takes 432.572 seconds, including 421.406 seconds of
extraction, and emits 6,542 bodies. It performs 6,542 new decompilations and has
no extraction-cache hit. Four shared-header errors then block source validation.
The first attempt plus continuation totals 523.295 seconds to this partial
export. This is an observed recovery path with cached metadata, not a clean
cold-start speed ratio against Ghidra. Both backends have zero functions accepted
by the local gate on this sample, because neither gets past header validation.

An additional radare2 invocation after that completed extraction measures a
real cache hit: 8.081 seconds, zero decompilations, and unchanged source/header
hashes. Its normalization stage takes 2.093 seconds. Thus Ghidra's faster cache
resumes on the small corpus do not generalize to this case with the current
global-name replacement code. The cached radare2 export still has the same
header failures and partially recovered metadata; this is not a validated
reconstruction.

Both large exports redeclare `isblank` despite its standard-header macro, and
both conflict with host declarations for `readlink`, `recvmsg`, and `sendmsg`.
The radare2 export also declares the imported objects `optarg` and `stdout` as
functions. Shared import/type handling therefore needs improvement regardless
of the selected native backend.

## Recommended next changes

Use headless Ghidra/PyGhidra for the next bulk-extraction work, with radare2 kept
as a lower-memory option and independent comparison. First fix function aliases
and thunk targets, bulk radare2 cross-reference extraction and failure handling,
required casts, and target-aware shared declarations. Then optimize the measured
global-name matching bottleneck and repeat these source checks. The ordered
follow-up is recorded in [IMPLEMENTATION_PLAN.md](../design/IMPLEMENTATION_PLAN.md).

PyGhidra provides direct access to Ghidra's API in a headless Python process.
That supports the deterministic bulk worker used here. An MCP integration was
not benchmarked; these results do not show an accuracy or speed benefit from
adding an LLM-controlled MCP loop. For this pipeline, using MCP for optional
interactive investigation while keeping bulk extraction in PyGhidra is an
architectural recommendation, not a measured MCP comparison.
See the [official PyGhidra API documentation](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/PyGhidra/src/main/py/README.md).

## Reproduction and evidence

Configure the toolchain as described in [GHIDRA.md](../guides/GHIDRA.md), then run inside
the WSL virtualenv:

```bash
python -m unittest tests.test_comparison

python -m benchmarks.compare_backends --trials 1 \
  --report .clawmark-cache/benchmarks/source-accuracy-comparison.json

python -m benchmarks.compare_backends \
  test_files/a.out test_files/libjnap_diagnostics.so test_files/buried_treasure \
  samples/wpa_cli test_files/arsenal --no-fixtures --trials 3 \
  --large-binary test_files/rootfs_extracted2/usr/sbin/wpa_supplicant \
  --large-timeout 600 \
  --report .clawmark-cache/benchmarks/controlled-backend-comparison.json

python -m benchmarks.probe_backend_options
```

[compare_backends.py](../../benchmarks/compare_backends.py) records binary hashes, tool versions,
implementation hashes, settings, per-run metrics, source hashes, logs, and output
locations. Each source-fixture run also retains `accuracy.json` with the exact
function text, observed calls, and compiler diagnostics. No source oracle is
sent to a backend. Local reports and exports are intentionally in ignored cache
and temporary directories; the fixture and measurement code are part of this
branch.

[BACKEND_COMPARISON.json](BACKEND_COMPARISON.json) preserves the measurements in
the repository: every corpus timing, stage metrics, memory, coverage, binary and
implementation hashes, source-oracle scores, configuration probes, and profile
hotspots. Full local logs and exports are at the paths recorded in that snapshot.

The source fixtures were re-scored from unchanged artifacts after the call
parser learned the valid `(*printf)(...)` spelling. This corrected an initial
under-count of radare2 calls without changing native output or timing.

The reconstruction invariant runner, all 53 pipeline/backend/scoring tests
(including native Ghidra integration), and Ruff checks pass. Formatting leaves
the implementation unchanged, and `git diff --check` passes. Passing these tests
does not erase the measured export defects; they are recorded here and in the
follow-up plan.

The known-source accuracy corpus is small and x86-64 only. Real samples include
ARM32 and AArch64, but have no source oracle in this experiment. The largest
native input is 3.3 MB; these results do not establish performance on hundreds
of megabytes, packed binaries, or other executable formats.
