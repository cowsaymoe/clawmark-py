# Code map

The application lives in `src/clawmark/`. Package imports are absolute, for
example `from clawmark.reconstruction.writer import Reconstructor`. Tests,
benchmarks, and the setup script are checkout tools and are not included in the
installed application.

## Reconstruction flow

```mermaid
flowchart LR
    CLI[CLI] --> Backend[Static backend extraction]
    Backend --> Store[Persistent facts and evidence]
    Store --> Normalize[Normalize native identities]
    Normalize --> Preflight[Emit C and preflight shared headers]
    Preflight --> Naming[Reuse names and batch missing decisions]
    Naming --> Writer[Emit named C]
    Writer --> Validation[Compiler and evidence checks]
    Validation --> Repair[Bounded diagnostic repairs]
    Repair --> Validation
    Validation --> Export[Publish source and reports]
    Export --> Upload[Optional ZeroPath upload]
```

The pipeline emits and checks deterministic C before requesting model repairs.
Substantive native extraction gaps block new naming and repair requests unless
partial output is explicitly allowed. Shared headers must pass before naming
requests. Matching cached names remain reusable when native extraction is
incomplete; a resume retries missing functions and keeps successful native facts.
Native analysis, extracted facts, and accepted repairs are cached separately.
Disposable C drafts use the system temporary directory before publication, so
WSL validation does not need to work on a Windows-mounted cache filesystem.
Naming is enabled by default, with function and local-variable suggestions bundled
in the same request. `--no-rename` skips it. Each decision is cached independently
of its batch. Default exports go under the ignored `output/` directory.
The Ghidra JVM runs in its own worker process. `analyze` is a separate legacy
workflow using radare2, model analysis, and the findings database.

## Application entry points

| File | Responsibility |
|---|---|
| [cli.py](../src/clawmark/cli.py) | Argument parsing, configuration, command dispatch, and `ClawMarkAnalyzer`. |
| [__main__.py](../src/clawmark/__main__.py) | `python -m clawmark`; shares `cli.main` with the installed `clawmark` command. |
| [database.py](../src/clawmark/database.py) | SQLite findings, analyzed binaries, and analysis history. |
| [db_cli.py](../src/clawmark/db_cli.py) | Database maintenance through `clawmark-db` or `python -m clawmark.db_cli`. |
| [zeropath.py](../src/clawmark/zeropath.py) | Source packaging, ZeroPath submission, SARIF handling, and scanner exclusion rules. |

The root [clawmark.py](../clawmark.py) only preserves the original command. It
also redirects imports to the real package so running from a checkout does not
shadow `src/clawmark/`. Package initialization has no backend or provider side
effects. CLI configuration is discovered from the working directory, so installed
commands can use a project's `.env` outside this checkout.

## Static backends

`diagnostics/service.py` owns shared readiness reports used by `clawmark doctor`,
setup verification, and the Binary Ninja doctor. The lazy backend capability
catalog describes implemented operations independently of installation readiness
or collected evidence. Explicit probes run in a supervised child with verified
inputs and temporary native projects. See the [doctor guide](guides/DOCTOR.md).

| File | Responsibility |
|---|---|
| [backends/base.py](../src/clawmark/backends/base.py) | Backend protocols and selection rules; Ghidra is the default. |
| [backends/packing.py](../src/clawmark/backends/packing.py) | Bounded static detection of UPX-packed PE inputs before analysis or model work. |
| [backends/symbol_files.py](../src/clawmark/backends/symbol_files.py) | PE debug-directory and PDB identity reads, symbol-server fetch, and the verified symbol policy. |
| [backends/radare2.py](../src/clawmark/backends/radare2.py) | All radare2 commands, boundary normalization, and deadlines. |
| [backends/ghidra.py](../src/clawmark/backends/ghidra.py) | Worker lifecycle, RPC, version checks, and persistent native project identity. |
| [backends/ghidra_worker.py](../src/clawmark/backends/ghidra_worker.py) | The isolated `python -m clawmark.backends.ghidra_worker` process that owns the JVM and native project. |
| [backends/ghidra_decompile.py](../src/clawmark/backends/ghidra_decompile.py) | Bounded recovery of overlapping stack inputs with explicit stack memory and unchanged native analysis facts. |
| [backends/ghidra_evidence.py](../src/clawmark/backends/ghidra_evidence.py) | Static call, P-code, control-flow, and layout evidence extracted inside the worker. |
| [backends/ghidra_recovery.py](../src/clawmark/backends/ghidra_recovery.py) | Recover untyped tail-wrapper return signatures from native exits before C export. |
| [backends/binaryninja.py](../src/clawmark/backends/binaryninja.py) | Binary Ninja GUI adapter, host Python relay, staged input verification, and isolated native cache identity. |
| [backends/binaryninja_bridge/](../src/clawmark/backends/binaryninja_bridge/) | Self-contained GUI plugin, authenticated loopback protocol, static Pseudo C/tokens/types/IL extraction, and installer. |
| [reconstruction/binaryninja.py](../src/clawmark/reconstruction/binaryninja.py) | Digest-bound native local names and conservative Pseudo C spelling normalization. |

## Reconstruction

| File | Responsibility |
|---|---|
| [reconstruction/pipeline.py](../src/clawmark/reconstruction/pipeline.py) | Stage orchestration, naming, validation, bounded repairs, and publication. |
| [reconstruction/naming.py](../src/clawmark/reconstruction/naming.py) | Complete-function naming batches, per-function decision caches, shared request budgets, and naming coverage. |
| [reconstruction/writer.py](../src/clawmark/reconstruction/writer.py) | `Reconstructor`, `ProjectWriter`, `RenameMap`, C normalization, and source/header/build-file emission. |
| [reconstruction/store.py](../src/clawmark/reconstruction/store.py) | Job SQLite store, content-addressed artifacts, locks, and atomic publication. Separate from the findings database. |
| [reconstruction/symbols.py](../src/clawmark/reconstruction/symbols.py) | Native aliases, C++ import identities, and source tokens bound to native types, bytes, and individual call targets. |
| [reconstruction/native_types.py](../src/clawmark/reconstruction/native_types.py) | Native type spelling and declarations, preserving recorded opaque storage extents. |
| [reconstruction/recovery.py](../src/clawmark/reconstruction/recovery.py) | Evidence-based startup roles, typed global views over exported bytes, and native recovery summaries. |
| [reconstruction/context.py](../src/clawmark/reconstruction/context.py) | Reference indexing, bounded repair context, and dependency scheduling. |
| [reconstruction/repair_guard.py](../src/clawmark/reconstruction/repair_guard.py) | Anchored edits and conservative operation-preservation checks. |
| [reconstruction/manifest.py](../src/clawmark/reconstruction/manifest.py) | Mapping emitted functions and skipped coverage back to binary addresses. |

## Validation and model work

| File | Responsibility |
|---|---|
| [validation/compiler.py](../src/clawmark/validation/compiler.py) | Header/source compiler checks, diagnostic classification, and validation caching. |
| [validation/target.py](../src/clawmark/validation/target.py) | Target triples, ABI declarations, compiler flags, and type dependencies. |
| [validation/source_evidence.py](../src/clawmark/validation/source_evidence.py) | Cached Clang AST and layout facts from emitted C. |
| [validation/quality.py](../src/clawmark/validation/quality.py) | Native/source property comparisons and static replay through `clawmark-quality`. |
| [validation/upload.py](../src/clawmark/validation/upload.py) | Current validation, hashes, coverage, and explicit partial-upload gates. |
| [llm/analyzer.py](../src/clawmark/llm/analyzer.py) | Analysis and reconstruction prompts and response validation. |
| [llm/provider.py](../src/clawmark/llm/provider.py) | Hosted, local HTTP, and CLI provider adapters. |
| [llm/runtime.py](../src/clawmark/llm/runtime.py) | Retry-inclusive attempt budgets, usage accounting, and prompt limits. |

## Working on the project

Install with `python -m pip install -e ".[dev]"`. Run the
[test suite](../tests/README.md) before changing native integration, output
contracts, or package entry points. Run [benchmarks](../benchmarks/README.md)
separately when measuring accuracy or performance. The
[environment setup script](../scripts/setup_environment.py) installs dependencies
and checks native tools; `pyproject.toml` defines Python packaging.
