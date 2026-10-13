# Tests

Run these commands from the repository root inside the Linux/WSL virtualenv:

```bash
python -m pip install -e ".[dev]"
python -m unittest discover -s tests -t .
ruff check .
ruff format . --check
```

The normal suite uses fake model providers and local static fixtures. It makes no
model requests or uploads and never executes a sample binary. Compiler checks
need GCC or Clang; target-aware evidence tests use Clang.

| File | Coverage |
|---|---|
| `test_reconstructor.py` | C emission, normalization, provider isolation, persistence, and packaging invariants. Included in discovery and runnable with `python -m tests.test_reconstructor`. |
| `test_pipeline.py` | Caches, resume, budgets, guarded repairs, publication, and upload policy. |
| `test_naming.py` | Combined function/variable batches, CLI provider contracts, scoped mappings, byte/response limits, cache reuse, and default output/naming options. |
| `test_cli_providers.py` | Structured CLI authentication/model failures, safe recovery hints, retry classification, and refusal handling. |
| `test_recovery.py` | Native startup roles, typed global storage, safe tail/callback signatures, imported function references, input stack-register identity, unchanged ABI expressions, and diagnostic-path lookup costs. |
| `test_backends.py` | Backend contracts, worker deadlines, and optional native Ghidra reuse/locking/recovery, including ARM64 entry and tail-return fixtures. |
| `test_ghidra_decompile.py` | Bounded retries for overlapping native inputs, cancellation, normal option restoration, and preservation of configured decompiler options. |
| `test_binaryninja.py` | Authenticated GUI bridge, ownership/cancellation, pagination, settings, native C/token export, and optional Binary Ninja database reuse. |
| `test_fidelity.py` | Native aliases, target ABI, evidence checks, repair planning, and compiler caches. |
| `test_comparison.py` | Known-source benchmark scoring. |
| `test_symbols.py` | PE CodeView and PDB identity reads, symbol-file policy, download failure handling, and cache-identity contribution. |
| `test_inputs.py` | Verified binary/PDB acquisition, source replacement and mutation, cancellation, corrupt copies, and Ghidra worker-boundary verification without native tools. |
| `test_entrypoints.py` | Installed commands, compatibility launcher, setup bootstrap, and configuration outside the checkout. |
| `test_doctor.py` | Lazy capabilities, readiness and exit policies, redaction, native error categories, bounded subprocesses, verified target preflight, cleanup ownership, and opt-in real-provider probes. |
| `support.py` | Static backend and synthetic PE/PDB fixtures shared by tests and the synthetic benchmark. |

After configuring the native tools from the [Ghidra guide](../docs/guides/GHIDRA.md),
enable the native integration test explicitly:

```bash
CLAWMARK_TEST_GHIDRA=1 python -m unittest tests.test_backends
CLAWMARK_TEST_BINARYNINJA=1 python -m unittest tests.test_binaryninja
CLAWMARK_TEST_GHIDRA=1 python -m unittest tests.test_doctor.NativeDoctorTests.test_ghidra_static_target_probe
CLAWMARK_TEST_RADARE2=1 python -m unittest tests.test_doctor.NativeDoctorTests.test_radare2_static_target_probe
CLAWMARK_TEST_BINARYNINJA=1 python -m unittest tests.test_doctor.NativeDoctorTests.test_binaryninja_static_target_probe
```

The Binary Ninja test requires its licensed GUI and the installed
[ClawMark bridge](../docs/guides/BINARYNINJA.md).

To run a subset, use its package name, for example
`python -m unittest tests.test_pipeline tests.test_fidelity`.

The legacy analysis smoke test lives in `manual/analyze_smoke.py` and is excluded
from discovery. It compiles a trusted C fixture, then uses radare2 and a configured
real provider to analyze it. It can make paid model requests. Run it explicitly
with `python -m tests.manual.analyze_smoke` when testing that integration.
