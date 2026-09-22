# Benchmarks

Run from the repository root after installing ClawMark and the relevant native
toolchains. These programs statically inspect binaries; they never run or emulate
the inputs, call models, or upload source.

| Module | Purpose |
|---|---|
| `benchmark_reconstruction` | Cold/resume measurements for one backend, or synthetic orchestration scaling using `tests/support.py`. |
| `compare_backends` | Paired timings for two selected backends, with known-source entry, call, C-validity, and optional cross-target property scoring. |
| `benchmark_fidelity` | ARM32/AArch64 known-source fixtures and static fidelity measurements. |
| `probe_backend_options` | Isolated decompiler-option accuracy probes, separate from timing runs. |

```bash
python -m benchmarks.benchmark_reconstruction ./binary --backend ghidra
python -m benchmarks.benchmark_reconstruction --synthetic-functions 1000 10000
python -m benchmarks.compare_backends --trials 1
python -m benchmarks.benchmark_fidelity
python -m benchmarks.probe_backend_options
```

With the [Binary Ninja GUI bridge](../docs/guides/BINARYNINJA.md) running, compare
it to Ghidra on the smaller samples and then the two selected corpus binaries:

```bash
python -m benchmarks.compare_backends \
  test_files/libjnap_diagnostics.so test_files/realloc test_files/a.out \
  samples/wpa_cli --large-binary samples/3cxsbc \
  --backends ghidra binaryninja --trials 3 --cross-fixtures \
  --analysis-timeout 300 --decompile-timeout 60 \
  --timeout 1800 --large-timeout 3600 \
  --report .clawmark-cache/benchmarks/binaryninja-comparison.json
```

Each real input gets three cold/resume pairs per engine, with independent caches
and alternating engine order. Native analysis and function deadlines are equal;
both engines run sequentially with naming and repair requests disabled. Trusted
x86-64 O0/O2 and ARM32/AArch64 O0/O2 fixtures, with and without symbols, run once
per engine. Cross-target checks measure constants, memory offsets/widths,
signed/unsigned predicates, and call arities from valid Clang ASTs. Unsupported
or invalid ASTs produce unknowns, not passes. These are selected property checks,
not equivalence proofs or a SAST comparison. Timing includes the native host and
transport: Windows Binary Ninja and WSL Ghidra are different environments.

Each command accepts `--help` for options and report destinations. Temporary native
projects and exports are retained for inspection; reports default to
`.clawmark-cache/benchmarks/`. The compiler inputs in `fixtures/` are trusted source
oracles; compiled artifacts stay outside the source tree. Fixture paths are resolved
from the benchmark module rather than from the caller's directory.

Published reports and their original JSON snapshots are in
[docs/benchmarks](../docs/benchmarks/). Historical paths and implementation hashes
still describe their original measured revisions. New comparisons hash the current
application package under `src/clawmark/`.
