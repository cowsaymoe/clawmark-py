# Capabilities and diagnostics

Run `clawmark doctor` to check local reconstruction readiness. It defaults to
Ghidra and prints actionable checks for the selected backend, the compiler, and
provider configuration. Other backends' implemented capabilities are listed in
the JSON report without checking or starting those engines.

```bash
python -m clawmark doctor
python -m clawmark doctor --backend radare2 --json
python -m clawmark doctor --backend binaryninja
```

Default checks inspect settings, installed packages, native installation files,
and bounded executable version output. They do not start a Ghidra JVM, contact
the Binary Ninja GUI, create a database or reconstruction cache, construct model
clients, or invoke model CLIs. Configuration is loaded from the working
directory's `.env`, as for other commands. If `python-dotenv` is missing, doctor
reports that failure and checks the process environment without parsing `.env`.

Ghidra checks use the pinned Ghidra 12.1.3, PyGhidra 3.1.0, and JPype1 1.5.2
requirements. A Java version found on PATH is only the bootstrap runtime:
Ghidra's launcher can choose a different installed JDK. Configured overrides
follow the pinned launcher's precedence, including `support/launch.properties`.
The effective JDK and JVM startup remain unverified until a probe.

## Explicit native probes

`--probe` starts an isolated Ghidra runtime, contacts the existing Binary Ninja
GUI bridge, or opens an empty radare2 session. It never launches or closes the
Binary Ninja GUI. The plugin must match the current ClawMark runtime; after
updating bridge code, run `clawmark-binaryninja install` and restart the GUI.

```bash
python -m clawmark doctor --probe
python -m clawmark doctor --backend binaryninja --probe
python -m clawmark doctor --target ./program --json
python -m clawmark doctor --target ./program --probe --timeout 300 --json
```

`--target` acquires a verified snapshot, inspects at most 64 KiB of executable
headers, reports ELF/PE/thin Mach-O architecture information when known, checks
the existing UPX pattern, and identifies the compiler target mapping when
available. Unknown formats and machine identifiers remain unknown. Recognized
packed PE inputs fail with the existing unpacking restriction.

Combining `--target` and `--probe` imports and analyzes the verified copy in a
temporary native project, then reports binary metadata and the function count.
Symbols are disabled for diagnostic probes. No target program is executed, no
source project is emitted, and no model or upload service is contacted.
Successful import does not verify decompilation, evidence completeness, or
reconstruction coverage. Native tools may write their ordinary runtime logs and
user runtime settings; diagnostic target projects use disposable storage.

The default work deadline is 60 seconds across checks. `--timeout` changes that
deadline; subprocess output is capped at 256 KiB per stream. Interrupted or timed
out probes get up to 10 seconds to acknowledge native cleanup before owned
processes are terminated. Temporary projects are deleted only after cleanup is
confirmed. Otherwise the report names the retained directory. A retained Binary
Ninja `session.json` records the owned session and staging location; close only
that diagnostic session before deleting its files. Under WSL, target staging
uses the configured `BINARYNINJA_SHARED_DIR` parent, or the working directory,
so the GUI host can access it.

## Status and report contract

Exit status is `0` for successful required checks, `1` for a failed required
check, `2` for invalid command arguments, and `130` for interruption. Local
readiness requires the selected backend and a compiler. GCC supplies syntax
checking; Clang additionally supplies target-aware AST/layout checks. Unverified
native startup is shown explicitly and does not fail a default local check.

Provider configuration is advisory by default. `--require-provider` makes those
local checks required. Only configuration and credential presence are inspected;
authentication, endpoint connectivity, and model access always remain unverified.
Reports do not contain API keys, credential-bearing URLs, bridge tokens, or raw
provider output.

`--json` writes one report to stdout with `schema_version: 1`. Its main fields are
`backend`, `scope`, `healthy`, `exit_code`, `checks`, `capabilities`, `target`, and
`native`. Each check has a stable `id`, `status` (`pass`, `fail`, or `unverified`),
`required`, `summary`, `details`, optional `failure`, and optional `remediation`.
Failures contain a stable `category` and a more specific `code` when available:

| Category | Meaning |
|---|---|
| `missing_tool` | A required executable or package is absent |
| `invalid_settings` | Configuration or an installed version is incompatible |
| `unsupported_target` | A known target restriction prevents the operation |
| `unsupported_operation` | The adapter does not implement the requested operation |
| `cancelled` | The operation was interrupted |
| `resource_limit` | A deadline, output size, or other work limit was reached |
| `analysis_failure` | Analysis or transport failed without a more specific classification |

Input failures retain `input_changed` and `input_corrupt` codes. Unstructured
legacy native error strings are classified as `analysis_failure`; their wording
does not determine the category. Capabilities separate implemented operations,
readiness, target applicability, restrictions, and evidence actually collected.
Unsupported native layout/IL evidence from radare2 carries an explicit limitation.

The shared Python entry points are `diagnose(DoctorOptions(...))` in
`clawmark.diagnostics.service` and `backend_capabilities(name)` in
`clawmark.backends.capabilities`. Neither requires CLI parsing. Importing the
capability catalog starts no tools.

## Existing workflows and caches

The setup script uses the same checks with runtime probing enabled.
`clawmark-binaryninja doctor` remains a bridge-only runtime check and preserves
its successful native identity JSON shape; compiler and model settings do not
determine its exit status.

Native worker and bridge failures now carry structured categories. Reconstruction
adds them alongside existing omission reasons, evidence gaps, and failure/status
text. Existing success gates and command exit behavior remain unchanged.

There is no SQLite migration. Ghidra worker and Binary Ninja runtime hashes change
with this release, so extracted facts may need refreshing. Their existing native
analysis identities remain unchanged where analysis policy/settings still match.
Historical caches remain intact; no unaudited compatibility mapping is introduced.
Matching downstream naming/repair identities continue to govern reuse.
