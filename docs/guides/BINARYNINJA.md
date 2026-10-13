# Binary Ninja GUI backend

`reconstruct` and `scan` accept `--backend binaryninja`. Ghidra remains the
default, and the legacy `analyze` command still uses radare2.

This integration supports Binary Ninja **6.x**, tested with **6.0.10601 Personal**.
Personal supports Python inside the GUI; standalone headless use requires a
Commercial or Ultimate license. ClawMark uses the official API in a small GUI
plugin, with an ordinary Python relay for the CLI. It does not import the
licensed API into ClawMark's process. See Binary Ninja's
[license comparison](https://binary.ninja/purchase/) and
[Python API](https://api.binary.ninja/).

The direct API exposes typed source tokens, layouts, native references, and IL
in one versioned extraction contract. Binary Ninja's
[MCP service](https://docs.binary.ninja/guide/mcp.html) is useful for interactive
inspection, but this backend does not require an MCP client or an AI provider.

## Setup

Activate the license in Binary Ninja and install ClawMark normally. Then run:

```bash
python -m pip install -e ".[dev]"
clawmark-binaryninja install
# Open or restart Binary Ninja, leaving its GUI running.
clawmark-binaryninja doctor
python -m clawmark reconstruct test_files/realloc \
  --backend binaryninja -o output/realloc_bn \
  --no-rename --repair off --max-llm-calls 0
```

`python -m clawmark.backends.binaryninja install` and `doctor` are equivalent
when the console entry point has not yet been installed. Reinstall the plugin
and restart the GUI after changing bridge code; `doctor` detects an old loaded
version. The installer only replaces a plugin marked as owned by ClawMark.

The plugin is installed under Binary Ninja's user plugin directory as
`clawmark_bridge`. On Windows this is
`%APPDATA%\Binary Ninja\plugins\clawmark_bridge`. Ordinary host Python 3.10+
runs the relay; it needs no third-party packages or Binary Ninja license.

### Windows Binary Ninja with WSL ClawMark

Keep the existing Linux virtualenv and Ghidra installation. The backend locates
Windows `python.exe`, translates paths with `wslpath`, and stages input files on
the shared filesystem. Inputs may originate in WSL `/tmp` or `/home`; the GUI
receives a verified staged copy. Use these overrides if discovery is unsuitable:

```bash
export BINARYNINJA_PYTHON='/mnt/c/Users/you/AppData/Local/Programs/Python/Python310/python.exe'
export BINARYNINJA_SHARED_DIR='/mnt/f/Development/clawmark-py/.clawmark-cache/binaryninja-bridge'
```

Use a directory accessible to both Windows and WSL for `BINARYNINJA_SHARED_DIR`.
It defaults to `.clawmark-cache/binaryninja-bridge` in the current directory.
The bridge binds only to Windows loopback. The Windows relay avoids depending
on WSL networking mode or port forwarding.

## Configuration and caches

| Setting | Default | Meaning |
|---|---|---|
| `BINARYNINJA_PYTHON` | Auto-detected | Ordinary Python on the GUI's host; Windows Python for a Windows GUI. |
| `BINARYNINJA_SHARED_DIR` | `.clawmark-cache/binaryninja-bridge` | Staged binaries, native metadata, and owned BNDB analysis caches. |
| `BINARYNINJA_ANALYSIS_TIMEOUT` | `300` | Seconds for native import, analysis, database save, and metadata export. |
| `BINARYNINJA_DECOMPILE_TIMEOUT` | `60` | Seconds for one function or evidence request. |
| `BINARYNINJA_ANALYSIS_OPTIONS` | `{}` | JSON overrides for existing `analysis.*` boolean, integer, or string settings. Unknown settings and invalid types fail visibly. |

ClawMark explicitly sets `analysis.mode` to `full` and
`analysis.limits.maxFunctionSize` to `0`, unless overridden. There is no default
function-size filter. The bridge records the effective native settings.

Reconstruction now acquires a private input snapshot before deriving cache
identities. `ANALYSIS_TIMEOUT` bounds copy and verification work. The GUI receives
a verified staged copy of those committed bytes; later changes to the caller's
original file do not affect analysis. The bridge checks its copy before loading
and before saving native analysis. A corrupt retained copy is an explicit error.

The `verified-input-v1` input policy requires one fresh native analysis and
extraction after upgrading; old caches remain intact. Manifest schema 5 records
the committed digest, size, and policy while retaining the original path for
provenance. This bridge update requires `clawmark-binaryninja install` and a GUI
restart as described above.

Native analysis is keyed by the binary hash, Binary Ninja version, analysis
defaults and overrides, import policy, and ClawMark cache namespace. Export
caches additionally identify the bridge implementation and protocol. Changing
export code can reuse the BNDB while rebuilding source facts. Changing analysis
settings creates a separate BNDB. `--cache-dir` isolates the namespace even when
several comparisons use the same shared staging directory.

The GUI is required for identity validation on a resume, even if all extraction
facts are already cached. Resume an export with its original backend and cache:

```bash
python -m clawmark reconstruct test_files/realloc \
  --backend binaryninja -o output/realloc_bn --resume \
  --no-rename --repair off --max-llm-calls 0
```

The plugin owns a separate BinaryView; it does not attach to or modify a view
opened by the user. One ClawMark native session runs at a time. Requests carry
an ownership identifier and deadlines. Cancellation aborts the owned analysis;
completed extraction facts remain cached. ClawMark never terminates the GUI.
An abandoned idle session expires after five minutes.

## Evidence and limitations

Exports retain raw Pseudo C, source digests, token offsets, native function
ranges, call references, types/layouts, and HLIL evidence. Selective evidence
adds bounded HLIL/MLIL operation summaries. Inferred types and arguments remain
inferred; a direct call is confirmed only when native references, LLIL, and
HLIL agree on the target. The shared reader also accepts historical Ghidra
`high_pcode_present` packets through the common `high_il_present` field.

Typed source bindings normalize native identifiers and references before their
offsets move. Plain C spelling changes preserve initializer values and convert
display annotations to comments; native string tokens identify content quotes
that need C escaping. Cast display is enabled so pointer arithmetic retains its
native access widths. When HLIL and MLIL agree on a signed integer comparison,
an exact literal-expression token binding preserves the constant's signed width
in C; the binding is recorded as an inference. Exact native record offsets use explicit
padding; unknown object extents, unsupported layouts, indirect jumps, and
unresolved signatures remain reported. A zero-width native void placeholder is
recorded as such, not emitted as a C field. The presence of a Pseudo C body does
not establish that it is valid C or equivalent to the binary. Complex C++ class
declarations, reference types, inheritance annotations, and some anonymous
native types are not yet fully lowered to C; they can block shared headers.

The ordinary coverage, validation, evidence, and upload gates apply. An
incomplete reconstruction returns nonzero and retains its reports. No sample
is executed or emulated. Model requests and uploads are disabled in the
commands above.

Connection credentials stay in the GUI user's profile under
`clawmark/connection.json`. They are not included in reports or command-line
arguments. Requests authenticate to loopback, bypass HTTP proxies, and expose
only static extraction operations. `clawmark/bridge.log` records native errors.

## Validation and comparison

```bash
python -m unittest tests.test_binaryninja tests.test_comparison
CLAWMARK_TEST_BINARYNINJA=1 python -m unittest tests.test_binaryninja
```

The opt-in test compiles a trusted fixture, inspects it without executing it,
and checks native database reuse. Normal discovery uses local protocol and C
fixtures without a license or GUI.

See the [comparison guide](../../benchmarks/README.md) for the paired benchmark
command and [measured comparison](../benchmarks/BINARYNINJA_COMPARISON.md) for
results and limits. In this environment Binary Ninja runs on Windows and
Ghidra runs in WSL; end-to-end timings include that difference.
