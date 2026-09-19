# Reconstruction implementation and measurements

For the subsequent comparison with a fixed implementation, repeated timings,
a larger firmware binary, and known-source accuracy checks, see
[BACKEND_COMPARISON.md](BACKEND_COMPARISON.md). Its findings expose call-linkage,
cast, and prototype issues that the implementation checks below did not measure.

Measured in WSL on 2026-09-19 UTC, on `feature/scalable-reconstruction`, against
baseline `3171899`. These are individual local observations, not statistical
performance guarantees. Some checks ran alongside other local work.

The native corpus used radare2 5.9.7 with `pdg`, and Ghidra 12.1.3 / PyGhidra
3.1.0 / JPype 1.5.2 with a full JDK 21. Python was 3.13, GCC 15.2.0, and the host
was WSL2 x86-64. Ghidra setup is documented in [GHIDRA.md](../guides/GHIDRA.md).

Every measurement used zero model calls. Samples were statically inspected,
never executed or emulated. No source was uploaded to ZeroPath. Consequently,
there is no measured dollar saving, live repair success rate, or scanner recall
claim in these results.

## Coverage against the baseline

The baseline disabled AI naming and rewriting. Its existing outputs were checked
again with the current compiler gate, including header validation, so the table
does not compare different definitions of a blocking diagnostic. New runs used
`--repair off --max-llm-calls 0 --min-function-size 0`.

| Binary | Format | Size | Baseline: parseable / emitted | radare2: parseable / emitted | Ghidra: parseable / emitted |
|---|---|---:|---:|---:|---:|
| `a.out` | x86-64 ELF PIE, symbols | 30,704 B | 1 / 1 | 8 / 8 | 9 / 9 |
| `libjnap_diagnostics.so` | ARM32 ELF shared object, stripped | 11,988 B | 5 / 5 | 10 / 10 | 7 / 7 |
| `buried_treasure` | x86-64 ELF, static and stripped | 384,144 B | 45 / 50 | 55 / 55 | 67 / 67 |
| `wpa_cli` | AArch64 ELF, stripped | 85,336 B | 0 / 198 | 208 / 208 | 196 / 196 |
| `arsenal` | AArch64 ELF static PIE, stripped | 691,832 B | timed out at 90 s | 458 / 875 | 441 / 999 |

"Parseable" means that the function's entire translation unit passed the local
syntax/declaration gate. Other type errors remain visible in `DIAGNOSTICS.json`.
This is deliberately conservative about functions sharing a file, but it does
not establish semantic equivalence, successful linking, or ZeroPath coverage.

All five completed radare2 exports account for every discovered function with
either an emitted body or an explicit disposition. Import/linkage thunks may be
excluded; small and large bodies are retained. `arsenal` is partial with both
backends and returns nonzero. Default scan/upload gating rejects it.

Ghidra inventories differ: for example, `wpa_cli` has 404 discovered entries and
208 import/linkage exclusions, while radare2 has 310 entries and 102 exclusions.
Ghidra also changes function boundaries and image bases. Its byte coverage uses
native address ranges; radare2 uses the union of function extents. Counts and byte
totals are not interchangeable measures of backend quality. These unexplained
differences initially kept radare2 as the default. After the subsequent
[backend comparison](BACKEND_COMPARISON.md), the user selected Ghidra/PyGhidra
as the default while the export improvements remain pending.

## Runtime and memory

| Binary | radare2 first cold run, s | radare2 current resume, s | Ghidra first cold run, s | Ghidra current resume, s |
|---|---:|---:|---:|---:|
| `a.out` | 5.328 | 2.923 | 9.139 | 0.768 |
| `libjnap_diagnostics.so` | 5.127 | 2.872 | 8.438 | 0.767 |
| `buried_treasure` | 7.883 | 3.323 | 9.841 | 0.818 |
| `wpa_cli` | 12.094 | 3.424 | 14.301 | 1.218 |
| `arsenal` | 234.922 | 7.635 | 77.900 | 5.131 |

Cold figures preceded the final identifier lookup optimization. Current resume
figures were measured after it, and are not controlled cold/resume speedup
factors. Native extraction time remained separately observable. Every current
resume reported a completed binary-cache hit, zero decompilations, and zero model
attempts, while re-emitting and revalidating source.

Profiling `arsenal` found that a regex containing every function name still
dominated normalization after lookup compilation was cached. Ordinary references
now use a token scan and dictionary lookup, with explicit handling for unusual
native symbols. Its radare2 normalization time fell from 17.165 s on an earlier
resume to 1.282 s; total resume time fell from 23.875 s to 7.635 s. All C/header
hashes were identical across this optimization for the five radare2 samples.

| `arsenal` observation | radare2 | Ghidra |
|---|---:|---:|
| Cold extraction, including backend shutdown | 208.826 s | 61.519 s |
| Current resume normalization | 1.282 s | 1.885 s |
| Current resume emission | 0.992 s | 0.411 s |
| Current resume validation | 1.909 s | 2.015 s |
| Current resume Python peak RSS | 78.9 MiB | 54.0 MiB |
| Cold largest-child peak RSS | 277.7 MiB | 2,030.7 MiB |

RSS comes from Linux `getrusage`. The child field is a maximum for completed
children, not the sum of simultaneous processes or a per-stage memory profile.
Ghidra's lower extraction latency on this sample comes with substantially higher
memory use. Backend identity checks, imports, cache publication, and process
startup also contribute to total runtime outside the listed stages.

The optional worker was refreshed after formatting changed its code fingerprint.
It reused completed native analysis, then subsequent invocations reused extracted
facts without starting the worker. Native type-writer ordering can change when
facts are refreshed; source provenance hashes always describe the current export.

## Synthetic scale checks

The offline backend fixture supplies a connected call graph and one complete
336,042-byte function body. C validation, the SQLite/artifact store, and export
publication are real. This measures orchestration, not native decompiler speed;
synthetic address/size values are not binary coverage measurements.

| Functions | Cold run | Resume | Resume normalization | Resume validation | C files | Model calls |
|---:|---:|---:|---:|---:|---:|---:|
| 1,000 | 6.275 s | 0.415 s | 0.054 s | 0.099 s | 11 | 0 |
| 10,000 | 78.851 s | 3.179 s | 0.321 s | 1.709 s | 101 | 0 |

All functions passed validation with no type diagnostics. Groups contain at most
100 functions or 256 KiB of function text; the oversized body occupies its own
file and is retained intact. Peak Python RSS across the synthetic process was
96.3 MiB. This is cumulative across its cold/resume runs.

Durable extraction checkpointing dominated the 10,000-function cold fixture
(74.921 s), making storage throughput a concrete next optimization target. A
future batched checkpoint policy would need to specify how much static work may
be replayed after a crash; accepted model responses should remain durable.

## Verification and acceptance

- The original invariant runner passed all 249 checks.
- All 47 pipeline/backend tests passed with the native Ghidra test enabled.
  Coverage includes budget/retry concurrency, complete prompt input, oversized
  bodies, guarded repairs, usage reporting, manual-edit protection, corruption,
  interrupted publication, and cache invalidation.
- The native fixture verified recovered calls, persistent projects, rejection of
  a second writer, and recovery after killing the worker. It compiled trusted C
  for static inspection and never executed the resulting binary.
- Ruff formatting and lint passed. Third-party `test_files/` and `samples/` were
  excluded from lint/format and were not modified.

The Phase 1 gate is met for the measured corpus and offline contracts. The
Ghidra implementation is operational, but the original coverage-parity target
is not met. The later user decision makes it the default without claiming
that parity. Live ZeroPath quality comparisons remain a separate, explicitly
authorized activity. The largest native sample here is under 1 MiB; the
10,000-function result is synthetic and does not establish throughput for a
large production binary.

## Reproducing the measurements

Run inside the WSL virtualenv:

```bash
python -m tests.test_reconstructor
python -m unittest tests.test_pipeline tests.test_backends
CLAWMARK_TEST_GHIDRA=1 python -m unittest tests.test_backends

python -m benchmarks.benchmark_reconstruction test_files/a.out test_files/libjnap_diagnostics.so \
  test_files/buried_treasure samples/wpa_cli test_files/arsenal \
  --backend radare2 --timeout 360 --report .clawmark-cache/benchmarks/radare2.json

python -m benchmarks.benchmark_reconstruction test_files/a.out test_files/libjnap_diagnostics.so \
  test_files/buried_treasure samples/wpa_cli test_files/arsenal \
  --backend ghidra --timeout 360 --report .clawmark-cache/benchmarks/ghidra.json

python -m benchmarks.benchmark_reconstruction --synthetic-functions 1000 10000 \
  --report .clawmark-cache/benchmarks/synthetic.json
```

The native benchmark creates an isolated cache/output for each binary, then runs
it cold and resumed with no model work. JSON retains manifests and metrics; logs
and exports are retained at the paths printed by the runner. The measured raw
reports in this workspace are `baseline.json`, `baseline-revalidated.json`,
`final-radare2.json`, `final-ghidra.json`, `optimized-resume.json`, and
`final-synthetic.json` under `.clawmark-cache/benchmarks/`. They are local cache
artifacts, not committed data.

The corpus is intentionally excluded from Git. Supply equivalent local samples,
or verify these SHA-256 identities:

| Binary | SHA-256 |
|---|---|
| `a.out` | `2de89e7ea8347d190dbd9314f8a8f5680678abe03e520a530ecd87c29fb99c72` |
| `libjnap_diagnostics.so` | `587cba5adf1f641128abdda54a54f1b025a5b90e965668aa256582349daf54de` |
| `buried_treasure` | `ef66ee6641e2d176411ef3e3247b9ffb78d1fc900e2d175f31cf9f0188129981` |
| `wpa_cli` | `07d22b034c8af2f073c626f6669d41dd148e01be9706fce8722b7517de8fd8bb` |
| `arsenal` | `d86f1e3acf72696a399a898800090e10165f397be28a4cf2223083d3b786a3d5` |
