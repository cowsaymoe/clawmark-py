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

The Decompiler Parameter ID analyzer is enabled by default. It records callee
parameters before individual callers are exported, reducing missing arguments
and conflicting signatures. Native tail-return recovery then retains return
values that the decompiler otherwise drops from untyped wrappers: a jump to
`calloc` can become a function returning its pointer instead of a void body.
Every exit must reach a compatible known function. Ordinary returns, unresolved
exits, explicit void signatures, and imported/user signatures are preserved.
These inferences appear in each affected function's `provenance.native_return`.

Unnamed input stack-pointer tokens can refer to the existing symbolic
`__frame_base` when native register identity and pointer width agree. This removes
undeclared register placeholders without inventing register values. Other
registers remain unresolved; this does not reconstruct a variadic argument list.

Ghidra can print imported function references as one-byte symbols in its
synthetic external block. The reconstruction pass joins their native storage
addresses to confirmed import thunks, retaining C++ destructors and C callbacks
as function references. Qualified names are replaced as complete identities.
This correction uses cached native facts and does not require reanalysis.

Native projects live under `<cache-dir>/ghidra/<identity>/`. The identity includes
the binary digest, toolchain versions, import policy, analysis settings, and
native signature-recovery implementation.
An OS lock enforces one writer, including across different export directories. Completed native
analysis survives a killed worker. Extractor changes can refresh C/facts without
repeating native analysis. Export checkpoints live separately in the cache's
SQLite store.

Reconstruction first acquires a private, read-only input snapshot. Copying and
verification use bounded reads under `ANALYSIS_TIMEOUT`; changing or replacing
the source during acquisition fails explicitly. Later changes to the original
do not change the committed bytes used for packing checks, symbol lookup,
native import, metadata, or selective evidence. Reports keep the original path;
adjacent PDB lookup still searches beside that original. A selected PDB is also
copied before GUID verification and import. Ghidra's autonomous PDB discovery is
disabled: only the selected, verified PDB is supplied to its universal analyzer,
so native preferences cannot bypass `--symbols` or opt-in downloading.

The `verified-input-v1` policy participates in native and extraction identities.
Updating from a pre-snapshot version requires one fresh analysis, including with
`--resume`. Old projects and checkpoints remain intact but are not presented as
verified. Later resumes reuse projects carrying matching input records. Native
workers check the binary/PDB digests before import and before committing analysis;
corrupt retained copies or inconsistent native records fail visibly. Operation
copies are removed after the last worker closes.

Manifest schema 5 and exported evidence include `input_verification`, containing
the committed SHA-256, size, and policy for the binary and any applied PDB. These
records contain no temporary paths. Existing scan/upload eligibility checks
remain unchanged, and older reports receive no retroactive verification claim.

Changes to native signature recovery or analyzer defaults require one fresh
analysis, including with `--resume`. Completed naming decisions remain reusable
when their full code/context inputs are unchanged.

ELF shared objects and position-independent executables linked at address zero
are imported at zero. Ghidra's ELF parser determines the preferred base before
import. This avoids the synthetic load bias that produced incorrect exception
boundaries, functions in data, and decompiler failures in the `3cxsbc` regression.
Other formats, relocatable object files, and nonzero linked bases retain native
loader defaults. The import policy participates in the native project key:
updating from the older importer requires one fresh analysis and extraction,
even with `--resume`. Existing caches remain intact, and subsequent runs reuse
the corrected project. See the [measured regression](../benchmarks/CPP_EXPORT_REGRESSION.md).

The default `.clawmark-cache` directory is supported. Ghidra rejects hidden
components and certain characters in project paths, so the worker opens such
caches through a temporary symlink with an acceptable path. Project data and
writer locks remain in the configured cache, and the alias is removed after
the project closes. Hidden parent directories and `TMPDIR` paths are supported;
the worker falls back to `/tmp` or `/var/tmp` when `TMPDIR` is unsuitable.

The worker exports symbols, signatures, call edges, strings, data bytes, native
type declarations, function address ranges, symbol/signature source, and
analysis bookmarks. Function ID evidence is retained when present in these
native records; no body is substituted or excluded based on similarity. The
native `recovered-types.h` preserves the original registry. Shared C declarations
use recovered target types and project-local API declarations. Clang validates
supported targets without importing host POSIX layouts. Remaining unknown types,
unsupported lowering, or ABI ambiguity remain visible in validation/evidence.

C++ namespaces, template specializations, and destructor names receive stable C
identifiers during export. Class placeholders retain their recorded byte extent
without inventing fields. Callback types and dynamic string types omitted by
Ghidra's type writer are exported from typed decompiler tokens, using native
paths and checked source offsets to distinguish identical short names. Those
bindings are retained in `EVIDENCE.json`; cached original C remains unchanged.
Generic callback parameters and globals can use a recovered function-pointer
type when all native calls through that variable agree. Conflicting signatures
or an incomplete operation inventory leave its original type unresolved.
Undefined byte references omitted by the native data iterator get incomplete
array declarations and byte lvalues. Their containing array extent and initializer
remain unknown instead of being guessed.
Uniquely identified C++ imports get separate C declarations. Overloaded imports
use native external addresses and consistent recovered thunk prototypes. Printed
calls are bound individually to native instruction targets with checked source
offsets, so two overloads in one caller stay distinct. The decompiler can follow
shared tails outside a function's listed ranges; those call targets require
matching instruction references too. When token bindings are unavailable, the
caller-wide fallback requires a single target. Ambiguous targets, indirect calls,
and conflicting prototypes remain unresolved.
See [FIDELITY.md](FIDELITY.md) for the evidence reports and selective CFG/P-code
extraction. Basic evidence reuses the ordinary decompile result.

`MANIFEST.json` retains native addresses, image base, image offsets, language and
compiler information, source spans, and dispositions. Inventories differ between
backends: Ghidra may include external linkage placeholders, identify additional
thunks, or split/merge functions differently. Ghidra byte coverage uses native
address ranges; radare2 uses function extents. Compare addresses and code, not
only counts or byte totals.

ELF entry addresses come from Ghidra's ELF parser with the actual load bias.
This works on ARM64 as well as x86, without relying on a `processEntry` convention
or choosing an arbitrary exported function. The first native `__libc_start_main`
argument can then identify the application `main` while preserving its body.

## Symbol files

A PE's debug directory records the name, GUID, and age of the PDB it was built
with. ClawMark reads that record, looks for the file as `--symbol-file`, then
under `<cache>/symbols/<guid><age>/`, then beside the binary, and with
`--symbols download` fetches it from the symbol server. The file is accepted
only when the GUID in its own info stream matches the binary's.

Acceptance deliberately ignores age. Microsoft's public PDBs report a different
age than the PE asks for while carrying the same GUID, so requiring both would
reject the correct file; both values are recorded in `MANIFEST.json` instead.

The verified file is bound with the PDB analyzer's force-load option rather than
Ghidra's own symbol search, so ClawMark owns caching and provenance. Force-load
skips Ghidra's identity check, which is why the GUID is verified first.

A public PDB supplies names, not types: recovered signatures remain native
inferences. Applying one moves most functions from a synthesized `fcn.<address>`
placeholder to their real names, which also removes them from AI naming, since
naming requests are only spent on address placeholders.

Downloading is opt-in because the request discloses the binary's exact build
identity to a third party. A download that was requested and failed is fatal,
as is a supplied file that is missing or belongs to another build; a non-PE
input or a PE without a reference is reported and reconstruction continues.

An applied symbol file participates in the analyzed project identity, so it
invalidates the native project and every cached decompilation. When none is
applied the key is absent, leaving existing caches reusable.

### Current limitation

Symbol files default to `off` because the emitted shared headers are not yet
robust to the type information a PDB brings. Measured on `winlogon.exe`
10.0.26100.9444, applying its public PDB moves every function from a
synthesized placeholder to a real name and cuts type diagnostics sharply:

| | without symbols | with symbols |
|---|---|---|
| functions with no recovered name | 2357 of 2536 | 0 of 2554 |
| names from the symbol file | 158 | 901 |
| `validation.type_errors` | 8368 | 65 |
| shared-header parse errors | 0 | 7 |
| coverage complete | yes | no |

The remaining parse errors are header emission gaps, not symbol handling: a
global whose native extent disagrees with its declared type, a renamed type the
header does not define, and a synthesized function type that is referenced but
not emitted. Until those are closed, enabling symbols trades a validated
project for a much better named one, which is a choice to make deliberately.

## Limits and configuration

- `GHIDRA_ANALYSIS_TIMEOUT=300`: native analysis deadline, in seconds. The parent
  allows an additional 60 seconds for JVM startup, import, and metadata export.
- `GHIDRA_DECOMPILE_TIMEOUT=60`: native deadline per function; the parent enforces
  a further 10-second transport allowance.
- `GHIDRA_ANALYSIS_OPTIONS={}`: a JSON object of existing Ghidra analyzer options.
  These override ClawMark's defaults. Use `{"Decompiler Parameter ID":false}`
  to disable parameter recovery. Unknown names fail visibly and the effective
  settings participate in cache identity.
- `SYMBOL_FILES=off`: `off`, `local`, or `download`. Selects whether a PE's
  PDB is applied, and whether it may be fetched. `--symbols`/`--no-symbols` and
  `--symbol-file` override it per invocation.
- `SYMBOL_SERVER_URL`: an `https://` symbol server; a plaintext URL or a
  redirect to one is refused. `SYMBOL_DOWNLOAD_TIMEOUT=60` bounds the fetch.
- `RECONSTRUCTION_DEEP_ANALYSIS` affects radare2 only. Changing it does not alter
  Ghidra's analysis or invalidate its native project and extracted facts.
- The transport rejects responses larger than 128 MiB rather than truncating C.
- `--decompiler auto|pdc|pdd|pdg` selects a radare2 plugin and requires
  `--backend radare2`; it cannot be used with the default Ghidra backend.

Keep the native project closed in the GUI while a worker uses it. Failed or timed
out extraction remains incomplete; model repair cannot manufacture a missing
function. Incomplete C is retained and requires `--allow-partial` to upload.

## When scan does not reach ZeroPath

`scan` reconstructs and validates C before submitting it. If reconstruction is
incomplete, it reports that the ZeroPath scan was skipped and points to
`RECONSTRUCTION_REPORT.md`. `DIAGNOSTICS.json` contains individual compiler
errors. Fix shared-header errors first: they prevent every dependent source
file from being checked. `--resume --repair off --max-llm-calls 0 --no-upload`
rechecks an existing export locally without model requests or submission.

An emitted function is not necessarily valid C. Large C++ binaries can also
contain unresolved overloads, globals, unusual register types, or native
decompiler failures. The terminal shows the first blocking diagnostics and
the number of missing functions; the reports retain the full details. Parseable
counts are conservative: one blocking source error marks its entire grouped
source file unresolved. They are not a measurement of ZeroPath's coverage.

`provider attempts: 0/100` does not by itself indicate a provider failure.
Inspect `REPAIR_PLAN.json` and the manifest's `repair_outcomes`: a request
larger than `MAX_PROMPT_BYTES` is rejected before contacting a provider. Shared
header failures should be fixed in deterministic export before increasing any
model budget. Repairs cannot fill functions Ghidra failed to decompile.

ClawMark preflights shared headers before spending requests on naming. A failed
preflight skips naming for that invocation; bounded header repairs remain
available when enabled. The naming report records `skip_reason`. On resume,
compatible cached header repairs are checked before naming is allowed to start.
Ghidra image-relative RTTI values retain their recorded integer widths, and
array dimensions embedded in native field names are removed from C field names
only when native array metadata establishes duplication. The original names
remain in `EVIDENCE.json`, with `emitted_name` identifying corrected C fields.

Odd integer values such as `undefined7` and `int7` use bit-precise `_BitInt`
declarations on supporting compilers, preserving truncation and sign extension.
These describe value widths; C object storage can include padding, so exported
native byte storage keeps its separate recorded extent. Unknown `BADSPACEBASE`
pointees remain incomplete, and unresolved register references remain visible.
Plain Ghidra C retains hexadecimal operands on continuation lines; instruction
address stripping is enabled only for radare2's `pdc` output.

For a native decompilation timeout, a larger `GHIDRA_DECOMPILE_TIMEOUT` can be
set for one invocation. This changes the function-extraction cache identity but
can reuse the existing native analysis project. Retry locally with a zero model
budget, then inspect coverage; a longer timeout does not guarantee recovery.

The native errors `Cannot properly adjust input varnodes` and `Overlapping input
varnodes` trigger one bounded retry with Ghidra's `stackvars` action disabled for
that function. The retry preserves explicit stack loads/stores and call arguments
instead of converting overlapping stack inputs to variables. Existing decompiler
options are retained and restored before the next function. The program's native
function boundaries, signatures, and variable storage are unchanged. Recovery
details appear in `EVIDENCE.json` and the manifest's native recovery summary;
a failed retry remains a substantive coverage gap.

This exporter upgrade reuses successful native facts only for explicitly audited
worker/recovery source hashes with identical analysis, ABI, symbols, evidence,
and timeout settings. Missing functions are retried. Naming decisions are keyed
by their complete code and native context, so unchanged functions retain their
completed decisions. Verify a resumed export with no new model work:

```bash
python clawmark.py reconstruct samples/3cxsbc-beta --resume \
  --max-llm-calls 0 --repair off
```

Known substantive extraction gaps block new naming and repair requests by default,
while still restoring matching cached names. Fix extraction before raising the
model budget; `--allow-partial` remains an explicit exception.

When provider calls fail, the terminal and report show failed-attempt counts and
the reason scheduling stopped. `RECONSTRUCTION_METRICS.json` retains individual
attempts and exception types. Unknown usage remains unknown; a failed request
does not establish that the provider billed nothing.
See the [large C++ export regression](../benchmarks/CPP_EXPORT_REGRESSION.md) for
measured improvements, remaining blockers, and a local reproduction command.

Packed executables need an unpacking step before application analysis. For
example, UPX sections can expose only an unpacking stub and callbacks to Ghidra;
successfully exporting those functions does not establish coverage of the
compressed application. ClawMark does not automatically unpack executables.
Recognized UPX-packed PE inputs stop before native analysis or model requests.
An explicit `--allow-partial` permits stub inspection and records the missing
payload in coverage; the export remains incomplete even if its C parses.
For a UPX-packed input, install [UPX](https://upx.github.io/) and use its
[decompression command](https://github.com/upx/upx/blob/devel/doc/upx.pod#decompress)
to write a separate input, then reconstruct that file:

```bash
mkdir -p unpacked
upx --no-env -d -o unpacked/program.exe program.exe
python -m clawmark scan unpacked/program.exe -o program_reconstructed \
  --no-upload --repair off --max-llm-calls 0
```

After resolving the reported validation and coverage gaps, submit the exported
project with `python -m clawmark upload program_reconstructed`. The unpacking
step does not run the sample. `--allow-partial` accepts known export gaps but
cannot recover a compressed payload or make an invalid source file parseable.

## Verification

```bash
python -m tests.test_reconstructor
python -m unittest tests.test_pipeline tests.test_backends
CLAWMARK_TEST_GHIDRA=1 python -m unittest tests.test_backends
python -m benchmarks.benchmark_reconstruction ./binary --backend ghidra --report ./ghidra-benchmark.json
```

The native tests compile trusted C and C++ fixtures and statically inspect them. They verify
project reuse, writer exclusion, crash recovery, and retained calls with ordinary
cache paths, the default `.clawmark-cache` name, hidden parent directories, and
Ghidra-restricted characters, a hidden `TMPDIR`, and C export of a C++ template
method, two imported overloads in one caller, and an undefined byte table. A PIE
with C++ exceptions checks function addresses against the linker's symbol table
and resolves an imported exception destructor by its native address.
An ARM64 fixture checks the ELF entry, recovered `main`, retained allocation
return values, and native input stack-pointer bindings. Callback fixtures cover
parameter, global, and inline cast types.
The tests fail if
the selected toolchain is unavailable. The corpus benchmark uses no model calls
and never uploads source. See [BENCHMARK_RESULTS.md](../benchmarks/BENCHMARK_RESULTS.md).

The integration follows the official [PyGhidra API](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.1.3_build/Ghidra/Features/PyGhidra/src/main/py/README.md),
[DecompInterface](https://ghidra.re/ghidra_docs/api/ghidra/app/decompiler/DecompInterface.html),
and [DataTypeWriter](https://ghidra.re/ghidra_docs/api/ghidra/program/model/data/DataTypeWriter.html).
