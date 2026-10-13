Note: `AGENT.md` is the canonical agent instruction file for this repository.
The same-directory `CLAUDE.md` is a shim containing only `@AGENT.md` (Claude
Code's import syntax, which inlines this file). Keep the shim as a regular file,
NOT a symlink — symlinks check out as useless plain-text path strings on Windows
clones without `core.symlinks`.

# ClawMark Introduction

ClawMark is an AI-powered binary reverse-engineering CLI written in Python. It
uses **headless Ghidra/PyGhidra** by default for reconstruction and scanning,
with **Binary Ninja's GUI API** and **radare2** available explicitly, and radare2 used by the legacy `analyze` command,
then applies an **LLM provider** only where the selected workflow needs it. Its
commands are:

- **`analyze`** — enumerate functions, identify each function's purpose, detect
  security vulnerabilities, and store everything in a SQLite database.
- **`reconstruct`** — decompile the binary and emit a C source project with recovered
  names/types, headers, and build descriptions for a source-level SAST scanner.
  Batched naming is enabled by default and model repairs are diagnostic-driven; binary equivalence
  or a clean native build is not guaranteed.
- **`scan`** — `reconstruct`, then package the result as a git repository and
  submit it to ZeroPath SAST, writing findings back as SARIF.
- **`upload`** — submit an existing reconstruction to ZeroPath without redoing the
  expensive decompile and LLM passes.

# Repository Layout

The installable Python package is in `src/clawmark/`. Use absolute package
imports (`from clawmark.llm.provider import ...`), and keep application code
independent of repository-only tests and benchmarks. `pyproject.toml` owns
packaging, dependencies, console commands, and Ruff's sample exclusions.

| Path | Role |
|---|---|
| `src/clawmark/cli.py`, `__main__.py` | CLI argument handling and application wiring; `clawmark` and `python -m clawmark` share the same entry point. |
| `src/clawmark/backends/` | Backend protocols, radare2 adapter, Ghidra adapter, isolated PyGhidra worker, and native evidence collection. |
| `src/clawmark/reconstruction/` | Staged pipeline, C writer, symbol normalization, context indexing, guarded repairs, cache store, and manifest. |
| `src/clawmark/validation/` | Compiler and target ABI checks, source evidence, fidelity comparisons/replay, and upload gates. |
| `src/clawmark/llm/` | Analysis prompts, provider adapters, shared attempt budgets, and prompt limits. |
| `src/clawmark/database.py`, `db_cli.py` | Findings database and its maintenance CLI (`clawmark-db`). |
| `src/clawmark/zeropath.py` | ZeroPath packaging, submission, and scanner exclusion constants. |
| `tests/` | Discoverable offline regressions and shared static fixtures; native Ghidra tests are opt-in. The invariant suite participates in discovery. |
| `tests/manual/` | Explicit integration workflows that can call paid models; never run speculatively or include them in ordinary discovery. |
| `benchmarks/`, `benchmarks/fixtures/` | Static accuracy/scaling experiments and trusted C fixture sources. Run with `python -m benchmarks.<module>` from the checkout. |
| `scripts/setup_environment.py` | Environment installer and native toolchain verification, distinct from Python packaging. |
| `docs/guides/`, `docs/design/`, `docs/benchmarks/` | Usage, architecture decisions, and historical measurements with their original JSON snapshots. |
| `clawmark.py` | Small compatibility launcher for old commands; redirects imports to the actual package so it cannot shadow it. |
| `output/` | Ignored default destination for `<binary>_reconstructed/` projects; `-o` overrides the destination. |
| `.env.example`, `requirements.txt` | Configuration reference and compatibility installer (`-e .[dev]`). |
| `test_files/`, `samples/` | Ignored, local third-party samples. Never lint, refactor, execute, or move them. |

See [docs/architecture.md](docs/architecture.md) for the module map and pipeline.
The package initializer stays lightweight: importing `clawmark` must not start a
backend, initialize a provider, or read configuration. Ghidra's subprocess runs
as `python -m clawmark.backends.ghidra_worker`; preserve its module-based launch.
Benchmark fixture paths resolve relative to the benchmark module, not the working
directory. Historical JSON reports retain their measured paths and hashes.

## The reconstruction pipeline

`Reconstructor.run()` delegates to `ReconstructionPipeline.run()`. Its numbered
stages are: extract/cache immutable facts -> normalize identities/declarations ->
emit C and preflight shared headers -> reuse cached names and batch missing names
when native extraction is complete and headers pass -> reuse
accepted body repairs and validate sources/evidence -> optional native evidence -> bounded
diagnostic repairs -> publish provenance, coverage, quality, plan, status, and
usage. Keep these stage comments accurate when changing the flow.

Shared-header preflight precedes naming requests. Failed or unavailable preflight
skips naming for that invocation while retaining bounded header repairs and honest
coverage reporting. Substantive native extraction gaps block all new naming and
repair requests unless `--allow-partial` is explicit; matching cached naming
decisions and accepted repairs remain reusable. Resume retries missing native
functions without discarding successful extraction or naming cache entries.
Native image-relative type aliases preserve their encoded integer widths.
Ghidra `.conflict` type names take the decompiler's `_conflict` spelling so
declarations match decompiled bodies; a spelling another type already holds
leaves the body reference unresolved instead of rebinding it. Array field
names containing dimensions are normalized only when native type evidence
establishes duplication; original field names remain in the evidence
alongside optional `emitted_name` metadata for layout checks.

Ghidra retries the two known overlapping-input errors with only `stackvars`
disabled, preserving explicit stack memory and native call arguments. Keep the
original decompiler options, the total timeout, and cancellation; restore normal
options before the next function. Never change native boundaries or prototypes
to manufacture coverage. Successful facts from a previous exporter may be reused
only through the explicit audited worker/recovery hash pairs; analysis, symbols,
ABI, evidence, and timeout identities must still match. Update the audit hashes
and run `tests.test_ghidra_decompile` after a retry implementation change.

Keep hexadecimal operands in plain C, including at the start of continuation
lines. Address annotation removal is specific to `pdc`. Odd Ghidra integer
aliases and slicing/concatenation helpers preserve value bits with `_BitInt`;
do not substitute those padded C value types for recorded native byte storage.
An opaque `BADSPACEBASE` declaration does not resolve the associated register
or establish a stack-frame binding.

`--plan-only` skips provider creation, naming, and repairs while emitting and
validating deterministic C. `--evidence selective` requests bounded additional
CFG/P-code; basic evidence reuses Ghidra's normal result. New-format scan/upload
gates also require current quality/evidence hashes and no confirmed mismatches
unless `--allow-partial` is explicit. Unknown evidence alone is not a mismatch.
Clang supplies target-aware AST/layout checks; GCC remains a syntax fallback.
See `docs/guides/FIDELITY.md`. Run `tests.test_fidelity` alongside the existing offline tests.

Every decompiled definition gets a valid, stable C identifier, including when no
model is available. Originals stay in the cache. No default size filter may drop
small or large bodies. Only confirmed import/linkage thunks are non-substantive
exclusions; failed extraction and explicit minimum-size filters create gaps.
Automatic grouping is capped at 100 functions or 256 KiB; an oversized function
stays intact. `--single-file` explicitly overrides grouping.

C++ namespace and template spellings must be normalized as complete identities.
Do not merge different namespaces or ambiguous overloads by their short names.
Native source-token type, byte, and call bindings are tied to the original C digest and offsets;
apply them before lexical cleanup, preserving the immutable cached C and native
type paths. Per-call bindings require native instruction targets; preserve
distinct overloads even within one caller. Opaque type storage uses recorded
extents, never invented fields. Undefined byte references use incomplete arrays
when the containing object's extent is unknown; never invent a bound or contents.

Native callback casts use the uniquely identified call's argument/return types.
Callback declarations require agreement across every native call through the
same variable; incomplete or conflicting evidence cannot establish a signature.
Typed global views share exported byte storage by address and extent; unresolved
storage remains external. Recover ELF `main` only when native startup evidence
and the first `__libc_start_main` argument agree, preserving ABI types and body
arithmetic. Native inferences are separate from AI edits in the manifest. Other
type/signature diagnostics stay visible; do not suppress them with empty
prototypes or guessed call arguments.

Synthetic external-block bytes can actually identify imported functions. Join
source-token storage addresses to confirmed import thunks before emitting byte
lvalues; keep C++ destructor and ordinary C callback references as functions.
Consume complete qualified names, preserve the immutable source, and leave
ambiguous import identities unresolved.

An unnamed stack register can use the existing symbolic frame base only when
the native token identifies the input stack pointer at the target's pointer
width. Register spelling alone is insufficient; modified or other registers
remain unresolved. Preserve the source digest and token offsets for this binding.

Ghidra's Decompiler Parameter ID analyzer is enabled by default, with explicit
`GHIDRA_ANALYSIS_OPTIONS` overrides taking priority. Read ELF startup from the
native ELF header and actual load bias; ARM64 need not use `processEntry`.
Untyped tail wrappers can inherit a return type only when every exit jumps to
compatible known functions. Preserve explicit void, imported, and user signatures,
and ambiguous exits. Native signature recovery belongs in the analyzed project
identity, and its evidence stays in function provenance.

A PE's debug directory names the PDB it was built with. ClawMark resolves,
caches, and verifies that file itself, then binds exactly it through the PDB
analyzer's force-load option, because force-load skips Ghidra's own identity
check. Acceptance is on GUID alone: a public PDB legitimately reports a
different age than the PE's CodeView record. Downloading stays opt-in; a
requested download that fails, a supplied file that is missing, and a file from
another build are all fatal, while a non-PE input or a PE with no reference is
an ordinary outcome. An applied symbol file joins the analyzed project identity
so it invalidates cached decompilations, and its key is absent when none is
applied so symbol-less runs keep their previous identity.

The default request budget is 100 provider attempts per invocation, including
retries, with one model worker. Backend access is serialized. Repairs use full
source and uniquely anchored edits, preserve operands/operations, and must improve
validation without introducing new blocking diagnostics. Two candidate rounds are
allowed per function/dependency revision across resumes. Transport/configuration
failures consume provider attempts, but do not permanently exhaust candidate rounds.
Permanent provider failures stop scheduling; three exhausted transient jobs open
the invocation's circuit. Prompt limits are bytes, not estimates of model tokens.

Naming bundles complete functions and their eligible local variables into one
structured request, shared by API and CLI providers. Preserve meaningful native
function names. Cache validated decisions per function/model/prompt/context;
changing batch membership must not discard completed decisions. Missing or failed
responses must remain retryable. An interrupt stops new attempts/retries and
retains responses from already dispatched batches before exiting. A failed
resume must preserve the previous completed export until publication starts.
Pack the full request envelope, including schema,
under the byte limit; response sizing is an estimate, not a token guarantee.
Keep naming coverage separate from binary coverage in reports. `--no-rename`
disables naming; a zero attempt budget must not create a provider.

`scan` and `upload` require current validation and complete recorded coverage;
successful AI rewriting is not a prerequisite. Incomplete reconstruction retains
artifacts and returns nonzero unless `--allow-partial` is explicit. Legacy unknown
coverage also needs that override. `--resume` protects manual edits; `--force`
replaces exported output only and retains expensive cached work. A publication
journal makes a hard interruption distinguishable from unrecorded manual edits.

Ghidra/PyGhidra is the default for `reconstruct` and `scan`, selected by the user
after the backend comparison. `--backend radare2` remains available; radare2
decompiler flags require it. Native Ghidra projects have one writer, bounded
analysis/decompiler deadlines, and no sample execution. The original coverage
parity target remains unmet; this default change does not waive validation or
upload gates. See `docs/design/IMPLEMENTATION_PLAN.md` and `docs/benchmarks/BACKEND_COMPARISON.md` for evidence
and remaining export improvements.

Zero-based ELF shared objects/PIEs retain their linked image base during import.
Import policy belongs in the native project identity: reusing analysis from a
different load bias can preserve incorrect exception boundaries and false code.

Recognized UPX-packed PE inputs stop before native analysis or model work. Static
unpacking is a separate preparation step; never run a sample to unpack it.
`--allow-partial` can inspect the packed stub, but coverage must retain the missing
payload and remain incomplete. See `src/clawmark/backends/packing.py` and
`docs/guides/GHIDRA.md`.

## Configuration

Configuration is environment-based, loaded via `python-dotenv` at CLI startup.
`AI_PROVIDER` selects the provider (`huggingface`, `openai`, `anthropic`,
`ollama`, `openai-compatible`, `claude-code`, `codex`), `AI_API_KEY` /
`AI_MODEL` / `AI_BASE_URL` / `AI_CLI_PATH` configure it, and `DATABASE_PATH`,
`LOG_LEVEL`, `API_TIMEOUT`, `MAX_RETRIES`, `MAX_FUNCTION_SIZE`,
`MIN_FUNCTION_SIZE`, and `ENABLE_DEEP_ANALYSIS` tune analysis behavior.
`PARALLEL_ANALYSIS` is a legacy unused setting. Reconstruction uses
`RECONSTRUCTION_CACHE_DIR`, `RECONSTRUCTION_DEEP_ANALYSIS`, `ANALYSIS_TIMEOUT`,
`MAX_LLM_CALLS`, `LLM_WORKERS`, `NAMING_BATCH_FUNCTIONS`,
`NAMING_MAX_OUTPUT_TOKENS`, and the three prompt/context byte limits. Optional
Ghidra settings and the paired toolchain are documented in `docs/guides/GHIDRA.md`.
`SYMBOL_FILES`, `SYMBOL_SERVER_URL`, and `SYMBOL_DOWNLOAD_TIMEOUT` control debug
symbol files for PE inputs on the Ghidra backend.
Binary Ninja Personal uses the owned GUI bridge documented in
`docs/guides/BINARYNINJA.md`. Keep its runtime self-contained: it is copied into
the GUI plugin and must not import the ClawMark application. Never import the
licensed API from the CLI or terminate the user's GUI. Record inferred HLIL/MLIL
facts separately from confirmed native call targets. Run `tests.test_binaryninja`
for bridge changes; `CLAWMARK_TEST_BINARYNINJA=1` explicitly enables native tests.
`HUGGINGFACE_TOKEN` and the `--hf-token` flag are legacy aliases for
`AI_API_KEY`. When you add a setting, document it in `.env.example` in the same
change.

`API_TIMEOUT` is deliberately **unset** by default. `create_provider()` applies a
per-provider default when it is None (30s hosted, 120s ollama, 300s CLI), because
one global number cannot suit both an HTTP call and a CLI subprocess that pays
process startup plus inference. Setting it overrides all providers at once —
which is how a local model previously inherited a 30s ceiling and never finished.

## Running commands

Always run project commands through **WSL** using the in-project virtualenv
(`.venv/` is a POSIX venv with `bin/`, not a Windows one):

```bash
wsl bash -lc 'cd /mnt/f/Development/clawmark-py && source .venv/bin/activate && python -m clawmark --help'
```

Common invocations:

```bash
python -m clawmark analyze <binary> [--force]
python -m clawmark reconstruct <binary> -o ./out --repair off --max-llm-calls 0
python -m clawmark reconstruct <binary> -o ./out --resume --max-llm-calls 100
python -m clawmark reconstruct <binary> --backend radare2 --decompiler pdg --repair off
python -m clawmark scan <binary> [-o ./out] [--sarif out.sarif] [--strict] [--no-upload]
python -m clawmark upload ./out [--sarif out.sarif]
python -m clawmark list
python -m clawmark export <binary> [--output report.json]
python -m clawmark.db_cli            # DB maintenance subcommands
python -m tests.test_reconstructor  # fast invariant tests (no radare2, no LLM, no network)
python -m unittest tests.test_pipeline tests.test_backends # offline contracts
python -m unittest tests.test_comparison # benchmark scoring contracts
CLAWMARK_TEST_GHIDRA=1 python -m unittest tests.test_backends # requires the pinned native toolchain
python -m tests.manual.analyze_smoke       # legacy smoke test; can make paid model calls
```

`scan` and `upload` shell out to the ZeroPath CLI, which holds its own
credentials — authenticate once with `zeropath auth <clientId> <clientSecret>`.
Both commands send source code to an external service, so do not run them
speculatively; `scan --no-upload` exercises the whole pipeline locally.

## Linting

`ruff` is the linter/formatter, installed with the `dev` extra. Sample exclusions
are configured in `pyproject.toml`; run `ruff check .` and `ruff format .` before
finishing. Run `python -m unittest discover -s tests -t .` for the local regression
suite. There is no CI in this repository, so these checks are yours to run.

# Programming Guidelines

Code can be "correct" in the sense of doing what we want, and yet still be bad
in the sense of encouraging further mistakes, making it harder for other AI
agents to read or iterate on your code, or making it unclear what the intent
behind it was. Here are some rules so you do not write code that is bad in
these ways.

Always take the time to introduce new features and fix bugs in the codebase in
the most maintainable way, even if it means modifying more than your user
initially expects. Be sure to highlight such roundabout changes in your
response, but otherwise feel free to perform refactors of bad code not
originally mentioned in your prompt.

**The underlying driving spec behind the software you're tasked with writing
should be clearly understandable just by reading your code.** This is the most
important rule. If it is not immediately clear what the code you are writing is
designed to do, refactor it until that is apparent just from its structure.
Anyone looking at your code should be able to tell why it is designed that way
and what purpose it serves. This helps AI models and humans that have to reread
the codebase and infer this information from scratch.

Treat the public interface of code you're writing or using as advertising an
implicit or explicit "spec", distinct from its internal implementation. As
previously stated, the spec should be clear, consumers should depend only on
the spec and not incidental implementation details, and consumers should
support the whole range of behavior that the spec suggests rather than just
what the code exhibits at the present date.

When modifying code you didn't write, do not maintain legacy behavior that you
can't identify a design motivation for. Clearly explain any differences in
behavior that your operator might not be aware of, but otherwise feel free to
make sensible design changes if they serve the purpose of making the code more
maintainable.

When designing data structures and functions, adhere to the representable-valid
principle as much as possible. Do not tolerate datatypes, structs, or database
tables with possible "invalid" configurations. Don't even let groups of
variables accessible from the same namespace have invalid configurations. Each
"invalid" datatype value is a possible failure state for the program to enter
into, and another requirement of the application for data accessors to reason
about, that could be offloaded to the type checker.

Bad:

```
type StreetLightStatus = {
  red_light: bool
  yellow_light: bool
  green_light: bool
}
var asyncLoadedData: Data | undefined = undefined
var asyncLoadedDataError: str | undefined = undefined
```

Better:

```
type StreetLightStatus = enum {
  RED
  YELLOW
  GREEN
}
var asyncDataState: {
   state: "loading"
} | {
   state: "errored"
} | {
   state: "loaded"
   data: Data
}
```

For untyped languages that do not support strict type definitions but still
support 'type hints', you should use those to express constraints. This codebase
is Python with type hints throughout (`Dict`, `List`, `Optional`) — keep new and
modified signatures annotated in the same style as their neighbours.

Variables should always contain an accurate copy of the data they advertise in
their name at each program step. Never populate datatypes with "dummy" or
placeholder values, even temporarily, because that creates a condition for
access that other programmers have to reason about. Neither should you return
objects or values that would give callers a literally incorrect state of the
world. If you catch yourself doing this, come up with a refactor that does not
require you to do so instead.

When key assumptions that your code relies upon to work appear to be broken,
and you cannot use the type system or good architectural design to remove the
possibility of errors entirely (which is always the first preference), fail
early and visibly, rather than attempting to patch things up. In particular:

- Lean towards propagating errors up to callers, instead of silently "warning"
  about them inside of try/catch blocks.
- Push error handling to type systems where possible by specifying stricter
  input & output types instead of attempting to throw errors or create
  fallbacks
- If you are fairly certain data should always exist, assume it does, rather
  than producing code with unnecessary guardrails or existence checks (esp. if
  such checks might mislead other programmers)
- Avoid the use of hasattr/getattr (or non-python equivalents) when accessing
  attributes and fields that should always exist.
- Never produce knowingly incorrect 'defaults' as a result of errors or missing
  data, either for users, or downstream callers.

Do not assume your user has context about system architecture, files, line
numbers, or programming concepts. Re-explain these details as necessary if they
have not already come up. This is also helpful for verifying that _you_
understand what's going on.

When writing or modifying tests, they should always fail when there is a
misconfiguration in order to avoid masking real errors. This includes missing env
vars, secrets, etc.

When fixing tests, make sure to identify the root cause and fix that, including
if it is a bug in the code being tested. Do not modify the tests to workaround
bugs in the code, instead fix the bugs.

# Domain-specific guidelines

These are the failure modes that actually bite in this codebase.

**radare2 output is untrusted input.** Every `r2pipe` command can return `None`,
an empty string, malformed JSON, or a partial structure depending on the binary,
its architecture, and which decompiler plugin is installed. Parsing and
normalizing that lives in `src/clawmark/backends/radare2.py`; the rest of the codebase consumes
already-normalized dicts. Do not scatter r2 commands or r2 output parsing into
`src/clawmark/reconstruction/writer.py`, `src/clawmark/llm/analyzer.py`, or the CLI.

**LLM output is untrusted input too, but a missing answer is not a crash.** The
prompts in `src/clawmark/llm/analyzer.py` demand strict JSON shapes; a model can still return
prose, truncated JSON, or renames that collide with C keywords or with each
other. Validate the shape at the boundary in `src/clawmark/llm/analyzer.py` and treat a
rejected response as "no suggestion for this function" — degrade to the original
decompiled names rather than emitting something bogus. Never let unvalidated
model output flow into generated C.

**Generated C must remain plausible C.** `ProjectWriter` output is meant to be
parsed by a SAST scanner, so identifiers must be valid C (`sanitize_c_identifier`,
`strip_r2_prefix`), renames must be conflict-free (`RenameMap.resolve_conflicts`),
strings must be properly escaped (`escape_c_string`), and functions must be
emitted in dependency order (`_topo_sort_functions`). When you add a new source
of identifiers or literals, route it through the existing sanitizer/escaper
instead of writing a second one.

**Never label reconstructed output as generated code.** ZeroPath excludes a file
from deep analysis when its header contains `@generated`, `auto-generated`, or
`autogenerated`, and skips paths under `vendor/`, `generated/`, `node_modules/`,
`dist/`, and `build/`. Reconstructed code *is* machine-produced, so adding a
conventional generated-code banner is a natural instinct — and doing it would make
the scanner silently skip the entire project while still reporting a successful
scan with zero findings. The wording of the emitted banners and `README.md` is
load-bearing, not stylistic. The constants live in `src/clawmark/zeropath.py`
(`GENERATED_CODE_MARKERS`, `EXCLUDED_DIRECTORY_NAMES`) and
`tests/test_reconstructor.py` asserts the markers stay absent.

**A finding is only useful if it maps back to the binary.** ZeroPath reports
against `src/main.c:42`, but that file and that function name were invented during
reconstruction — grouped by `ProjectWriter`, named by an LLM. Anything that changes
how functions are named, grouped, or skipped must keep `MANIFEST.json` truthful in
the same change, including the `skipped_functions` list. Silently dropping a
function is worse than emitting an ugly one: the scanner cannot report a
vulnerability in code it never received, and nothing in the results says so.

**Prompt edits are behavior changes.** The `*_PROMPT` constants define the
contract with the model, including the exact JSON keys the parsing code expects.
If you change a prompt's requested output shape, change the parser in the same
commit, and say so in your response.

**CLI naming runs process whole batches and return structured decisions.** `claude`
and `codex` are agentic coding tools; ClawMark supplies the complete naming packet
to one invocation, including multiple functions and their variables. ClawMark
validates and applies the resulting mappings. `ClaudeCodeProvider` passes
`--tools "" --disallowedTools "mcp__*"` and `CodexProvider` passes `--sandbox read-only`. Those flags
are load-bearing, not hygiene — without them, analyzing a binary could rewrite the
ClawMark checkout the command was launched from. Both providers also use the CLIs'
native structured output (`--json-schema` / `--output-schema`) rather than asking
for JSON in the prompt, so schema conformance is enforced by the tool. If you add
a third CLI provider, disable its tools in the same commit as you add it.

A signed-out Claude CLI can return an OAuth error in JSON with either exit status,
or hang without output. `LocalCliProvider._run` always passes a timeout and inspects
structured error fields even when stderr contains an unrelated warning. Expired
authentication is permanent for that invocation: stop after one attempt and retain
only the adapter's safe login hint in metrics, naming notes, and reports. Never
copy raw provider exception payloads into those artifacts. `AI_CLI_PATH` exists
for the separate case of several installs
on one machine (e.g. a Linux `claude` and a Windows `claude.exe` under WSL) where
`PATH` resolves to the wrong one.

**Cost and latency are real constraints.** Emit and validate before model repairs.
Keep naming enabled by default with an explicit opt-out, full function inputs,
batched function/variable requests, prompt byte limits, cached decisions,
shared retry-inclusive request budgets, and the provider circuit breaker. Never
filter export coverage using an AI eligibility limit. Unknown provider usage is
unknown, including interrupted requests; a request cap is not a dollar cap and
cannot bound a CLI provider's internal model turns. Keep negative flag aliases.


# Commit messages

Commit subjects in this repository are short, lower-case, imperative summaries
(`add provider support`, `fix ruff errors`, `add reconstruction mode`). Match that
style; there is no commitlint gate and no Conventional Commits requirement. Wrap
body lines at a reasonable width and explain *why* when the change is not
self-evident.

When pushing code:

- NEVER use `--no-verify`.
- If an error already existed on the branch, fix the error rather than ignoring
  it.
