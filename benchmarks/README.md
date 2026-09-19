# Benchmarks

Run from the repository root after installing ClawMark and the relevant native
toolchains. These programs statically inspect binaries; they never run or emulate
the inputs, call models, or upload source.

| Module | Purpose |
|---|---|
| `benchmark_reconstruction` | Cold/resume measurements for one backend, or synthetic orchestration scaling using `tests/support.py`. |
| `compare_backends` | Paired radare2/Ghidra timings and known-source entry, call, and C-validity scoring. |
| `benchmark_fidelity` | ARM32/AArch64 known-source fixtures and static fidelity measurements. |
| `probe_backend_options` | Isolated decompiler-option accuracy probes, separate from timing runs. |

```bash
python -m benchmarks.benchmark_reconstruction ./binary --backend ghidra
python -m benchmarks.benchmark_reconstruction --synthetic-functions 1000 10000
python -m benchmarks.compare_backends --trials 1
python -m benchmarks.benchmark_fidelity
python -m benchmarks.probe_backend_options
```

Each command accepts `--help` for options and report destinations. Temporary native
projects and exports are retained for inspection; reports default to
`.clawmark-cache/benchmarks/`. The compiler inputs in `fixtures/` are trusted source
oracles; compiled artifacts stay outside the source tree. Fixture paths are resolved
from the benchmark module rather than from the caller's directory.

Published reports and their original JSON snapshots are in
[docs/benchmarks](../docs/benchmarks/). Historical paths and implementation hashes
still describe their original measured revisions. New comparisons hash the current
application package under `src/clawmark/`.
