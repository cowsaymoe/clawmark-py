# Documentation

Start with the [project overview](../README.md) and [module map](architecture.md).
Commands in these documents run from the repository root inside the activated
Linux/WSL environment.

| Area | Document |
|---|---|
| Native tools and configuration | [Headless Ghidra setup](guides/GHIDRA.md) |
| Capabilities, tool readiness, and static probes | [Doctor guide](guides/DOCTOR.md) |
| Binary Ninja Personal GUI integration | [Binary Ninja setup](guides/BINARYNINJA.md) |
| Evidence, quality gates, and repair planning | [Fidelity guide](guides/FIDELITY.md) |
| Original scaling assessment | [Scalability review](design/SCALABILITY_REVIEW.md) |
| Implementation phases and remaining limitations | [Implementation plan](design/IMPLEMENTATION_PLAN.md) |
| Proposed improvements from REA and selection criteria | [REA adoption plan](plans/REA_ADOPTION_PLAN.md) |
| Techniques evaluated from ReAgent | [ReAgent comparison](design/REAGENT_COMPARISON.md) |
| Initial throughput measurements | [Benchmark results](benchmarks/BENCHMARK_RESULTS.md) |
| radare2 and Ghidra accuracy comparison | [Backend comparison](benchmarks/BACKEND_COMPARISON.md) |
| Binary Ninja and Ghidra measurements | [Binary Ninja comparison](benchmarks/BINARYNINJA_COMPARISON.md) |
| Evidence and caching follow-up | [Fidelity results](benchmarks/FIDELITY_RESULTS.md) |
| Running regression tests | [Test guide](../tests/README.md) |
| Running new measurements | [Benchmark guide](../benchmarks/README.md) |

Measurement JSON files stay beside their reports. They are historical snapshots:
paths and source hashes identify the measured revisions, before the package
reorganization. Their contents have been preserved. New benchmark runs record
the current `src/clawmark/` paths and hashes.
