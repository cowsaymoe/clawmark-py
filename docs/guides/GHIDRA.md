# Headless Ghidra backend

The default backend for `reconstruct` and `scan` uses full Ghidra analysis through
PyGhidra, with a separate worker process and a cached native project. Select
`--backend radare2` for radare2; the legacy `analyze` command also uses radare2.
Ghidra MCP is not required for this batch workflow. The backend comparison's
[remaining export limitations](../benchmarks/BACKEND_COMPARISON.md) still apply.

## Pinned toolchain

Use Ghidra **12.1.3 PUBLIC**, PyGhidra **3.1.0**, JPype **1.5.2**, and a full JDK
21 or later. Native integration was tested in WSL with Python 3.13 and JDK 21.
PyGhidra needs Python 3.9 or later. The adapter rejects mismatched Ghidra/PyGhidra
versions instead of silently reusing incompatible projects.

Download the official [Ghidra 12.1.3 release](https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.1.3_build)
and extract it in the Linux filesystem. The release archive
`ghidra_12.1.3_PUBLIC_20260817.zip` has SHA-256
`93a5d11a9ad510622acaaf908c556a7b9b764d338e78a7567f3689bf5081fd54`.

Inside WSL, activate this repository's virtualenv:

```bash
source .venv/bin/activate
python -m pip install -e ".[dev]"
export GHIDRA_INSTALL_DIR=/path/to/ghidra_12.1.3_PUBLIC
export JAVA_HOME=/path/to/jdk-21

python -m clawmark reconstruct ./binary -o ./out \
  --repair off --max-llm-calls 0
python -m clawmark reconstruct ./binary -o ./out --resume
```

`pyproject.toml` pins the Python bindings; `requirements.txt` remains a development
installation shortcut. `python scripts/setup_environment.py` installs the package
and verifies native launcher startup. Set the toolchain paths in `.env` to retain
them between sessions.

The release also bundles the matching PyGhidra wheel and JPype wheels under
`Ghidra/Features/PyGhidra/pypkg/dist`, allowing installation with pip's
`--no-index --find-links` options. A JRE alone is insufficient for the launcher.

## Operation and provenance

`src/clawmark/backends/base.py` defines the common extraction contract.
`src/clawmark/backends/ghidra.py` serializes requests to the
`clawmark.backends.ghidra_worker` module; Java logs go to a separate worker log.
The worker opens or imports one program, analyzes it once, saves it, and reuses
one `DecompInterface`. Every import is static; samples are never executed or
emulated by ClawMark.

Native projects live under `<cache-dir>/ghidra/<identity>/`. The identity includes
the binary digest, toolchain versions, and analysis settings. An OS lock enforces
one writer, including across different export directories. Completed native
analysis survives a killed worker. Extractor changes can refresh C/facts without
repeating native analysis. Export checkpoints live separately in the cache's
SQLite store.

The worker exports symbols, signatures, call edges, strings, data bytes, native
type declarations, function address ranges, symbol/signature source, and
analysis bookmarks. Function ID evidence is retained when present in these
native records; no body is substituted or excluded based on similarity. The
native `recovered-types.h` preserves the original registry. Shared C declarations
use recovered target types and project-local API declarations. Clang validates
supported targets without importing host POSIX layouts. Remaining unknown types,
unsupported lowering, or ABI ambiguity remain visible in validation/evidence.
See [FIDELITY.md](FIDELITY.md) for the evidence reports and selective CFG/P-code
extraction. Basic evidence reuses the ordinary decompile result.

`MANIFEST.json` retains native addresses, image base, image offsets, language and
compiler information, source spans, and dispositions. Inventories differ between
backends: Ghidra may include external linkage placeholders, identify additional
thunks, or split/merge functions differently. Ghidra byte coverage uses native
address ranges; radare2 uses function extents. Compare addresses and code, not
only counts or byte totals.

## Limits and configuration

- `GHIDRA_ANALYSIS_TIMEOUT=300`: native analysis deadline, in seconds. The parent
  allows an additional 60 seconds for JVM startup, import, and metadata export.
- `GHIDRA_DECOMPILE_TIMEOUT=60`: native deadline per function; the parent enforces
  a further 10-second transport allowance.
- `GHIDRA_ANALYSIS_OPTIONS={}`: a JSON object of existing Ghidra analyzer options.
  Unknown names fail visibly and settings participate in cache identity.
- `RECONSTRUCTION_DEEP_ANALYSIS` affects radare2 only. Changing it does not alter
  Ghidra's analysis or invalidate its native project and extracted facts.
- The transport rejects responses larger than 128 MiB rather than truncating C.
- `--decompiler auto|pdc|pdd|pdg` selects a radare2 plugin and requires
  `--backend radare2`; it cannot be used with the default Ghidra backend.

Keep the native project closed in the GUI while a worker uses it. Failed or timed
out extraction remains incomplete; model repair cannot manufacture a missing
function. Incomplete C is retained and requires `--allow-partial` to upload.

## Verification

```bash
python -m tests.test_reconstructor
python -m unittest tests.test_pipeline tests.test_backends
CLAWMARK_TEST_GHIDRA=1 python -m unittest tests.test_backends
python -m benchmarks.benchmark_reconstruction ./binary --backend ghidra --report ./ghidra-benchmark.json
```

The native test compiles a trusted fixture and statically inspects it. It verifies
project reuse, writer exclusion, crash recovery, and retained calls. It fails if
the selected toolchain is unavailable. The corpus benchmark uses no model calls
and never uploads source. See [BENCHMARK_RESULTS.md](../benchmarks/BENCHMARK_RESULTS.md).

The integration follows the official [PyGhidra API](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.1.3_build/Ghidra/Features/PyGhidra/src/main/py/README.md),
[DecompInterface](https://ghidra.re/ghidra_docs/api/ghidra/app/decompiler/DecompInterface.html),
and [DataTypeWriter](https://ghidra.re/ghidra_docs/api/ghidra/program/model/data/DataTypeWriter.html).
