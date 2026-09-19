Note: `AGENT.md` is the canonical agent instruction file for this repository.
The same-directory `CLAUDE.md` is a shim containing only `@AGENT.md` (Claude
Code's import syntax, which inlines this file). Keep the shim as a regular file,
NOT a symlink — symlinks check out as useless plain-text path strings on Windows
clones without `core.symlinks`.

# ClawMark Introduction

ClawMark is an AI-powered binary reverse-engineering CLI written in Python. It
uses **headless Ghidra/PyGhidra** by default for reconstruction and scanning,
with **radare2** available explicitly and used by the legacy `analyze` command,
then applies an **LLM provider** only where the selected workflow needs it. Its
commands are:

- **`analyze`** — enumerate functions, identify each function's purpose, detect
  security vulnerabilities, and store everything in a SQLite database.
- **`reconstruct`** — decompile the binary and emit a C source project with recovered
  names/types, headers, and build descriptions for a source-level SAST scanner.
  Naming is opt-in and model repairs are diagnostic-driven; binary equivalence
  or a clean native build is not guaranteed.
- **`scan`** — `reconstruct`, then package the result as a git repository and
  submit it to ZeroPath SAST, writing findings back as SARIF.
- **`upload`** — submit an existing reconstruction to ZeroPath without redoing the
  expensive decompile and LLM passes.

# Repository Layout

This is a **flat single-package-less repo** — all modules live at the repository
root and import each other directly (`from llm_provider import ...`). There is no
`src/` layout, no `pyproject.toml`, and no installed console script; everything
runs through `python clawmark.py <command>`.

| File | Role |
|---|---|
| `clawmark.py` | CLI entry point (`argparse`) and `ClawMarkAnalyzer`, which wires radare2 + AI + DB together for the `analyze`, `export`, `list`, and `reconstruct` commands. |
| `radare_analyzer.py` | `RadareAnalyzer` — the **only** place that talks to radare2. Wraps `r2pipe` commands (`aaa`, `afl`, `pdf`, `pdc/pdd/pdg`, `is`, `iz`, `ii`, `iS`, …) and returns plain dicts/lists. |
| `ai_analyzer.py` | `AIAnalyzer` — all LLM prompts (class-level `*_PROMPT` constants) and the calls built on them: vulnerability identification/classification, batch function renaming, variable renaming, function rewriting, type inference. |
| `llm_provider.py` | Provider abstraction. `LLMProvider.chat()` is the single interface. Two families implement it: HTTP API clients (`HuggingFaceProvider`, `OpenAIProvider`, `AnthropicProvider`, `OllamaProvider`, `OpenAICompatibleProvider`) and local CLI subprocess drivers (`ClaudeCodeProvider`, `CodexProvider`, sharing `LocalCliProvider`). `create_provider()` selects one from config; `strip_json_fences()` is the shared unwrapper for models that fence their JSON. |
| `reconstructor.py` | C emission and normalization: `RenameMap` (rename bookkeeping + conflict resolution), `ProjectWriter` (file grouping, header/type/globals/string generation, build files), and `Reconstructor.run()` which delegates to the staged pipeline. Also owns the C-correctness helpers every emitted identifier and literal must pass through (`sanitize_c_identifier`, `strip_r2_prefix`, `escape_c_string`, `generate_intrinsics_header`) and the exclusion sets (`CRT_FUNCTIONS`, `LIBC_GLOBALS`, `RUNTIME_DECLARED`, `IMPORT_TO_HEADER`). Largest and most intricate file in the repo. |
| `validator.py` | Syntax-checks emitted projects with target-aware Clang when ABI metadata is available, otherwise the existing compiler fallback. Separates blocking parse/declaration errors from other type diagnostics and caches results by source/header/compiler identity. Compile-only; never links or runs anything. |
| `manifest.py` | `MANIFEST.json` — the provenance record mapping each emitted symbol and source file back to its original backend name, address, and size, plus every skipped function and why. This is what makes a scan finding at `src/main.c:42` traceable to an address. |
| `zeropath_client.py` | Packaging (`git init` + commit, `README.md`, `.gitignore`) and submission via the ZeroPath CLI. Also owns `GENERATED_CODE_MARKERS` / `EXCLUDED_DIRECTORY_NAMES` — see the warning under *Domain-specific guidelines*. |
| `test_reconstructor.py` | Fast regression tests for the invariants that decide whether emitted C is usable by a scanner. Pure functions only — no radare2, no LLM, no network. |
| `reconstruction_pipeline.py` | Extraction, normalization, opt-in naming, emission, validation, guarded repair, and provenance/metrics publication. |
| `reconstruction_store.py` | Dedicated SQLite job/artifact store, content-addressed originals, locks, and journaled atomic export publication. Separate from the findings database. |
| `llm_runtime.py`, `repair_guard.py` | Shared attempt budget/usage ledger, prompt byte limits, anchored edits, and conservative operation preservation. |
| `binary_backend.py`, `ghidra_backend.py`, `ghidra_worker.py` | Backend contract, shared Ghidra default, and isolated PyGhidra worker with persistent native projects; see `GHIDRA.md`. |
| `ghidra_evidence.py`, `source_evidence.py`, `reconstruction_quality.py` | Native instruction/P-code evidence, cached Clang AST/layout facts, conservative property checks, and static replay. Missing correspondence remains unknown. |
| `c_symbols.py`, `target_c.py`, `evidence_context.py` | Token-based native aliases, target declarations and compiler flags, indexed repair context, and iterative dependency scheduling. |
| `upload_validation.py` | Current validation, provenance hashes, coverage, and explicit partial-upload gating. |
| `test_pipeline.py`, `test_backends.py` | Offline contracts plus opt-in native Ghidra reuse, writer lock, and crash-recovery checks. |
| `benchmark_reconstruction.py` | Static cold/resume corpus measurements with no model requests or uploads. |
| `compare_backends.py`, `comparison_fixture.c`, `test_comparison.py` | Paired backend timings and known-source entry/call/C-validity measurements; see `BACKEND_COMPARISON.md`. |
| `benchmark_fidelity.py`, `fidelity_fixture.c`, `test_fidelity.py` | ARM32/AArch64 static source fixtures and regression tests for identity, evidence, quality gates, planning, and caches; see `FIDELITY_RESULTS.md`. |
| `probe_backend_options.py` | Isolated source-fixture accuracy probes for radare2 casts and Ghidra parameter analysis; not a timing benchmark. |
| `database.py` | `BinaryDatabase` — SQLite schema and accessors for the `binaries`, `functions`, and `vulnerabilities` tables. |
| `db_utils.py` | Standalone DB maintenance CLI: export to JSON, prune old rows, vacuum, stats. |
| `setup.py` | **Not** a packaging file — installs Python dependencies, creates `.env`, and verifies the configured Ghidra/JDK launcher; `--backend radare2` installs/verifies radare2 instead. |
| `test_clawmark.py` | Smoke test: compiles a deliberately vulnerable C program with `gcc`, runs `clawmark.py analyze` on it, and checks the output. Requires `gcc` and `radare2`. |
| `.env.example` | Documents every supported environment variable. Copy to `.env`. |
| `test_files/` | Sample binaries and an extracted rootfs used for manual testing. Third-party content — do not lint, refactor, or "fix" anything under here. |

There is no `clawmark/` package directory. An abandoned package layout once left
stale `__pycache__` there; it has been deleted. Do not recreate it.

## The reconstruction pipeline

`Reconstructor.run()` delegates to `ReconstructionPipeline.run()`. Its numbered
stages are: extract/cache immutable facts -> normalize identities/declarations ->
optional naming -> emit deterministic C and reuse accepted repairs -> validate
headers then sources and evidence -> optional bounded native evidence -> bounded
diagnostic repairs -> publish provenance, coverage, quality, plan, status, and
usage. Keep these stage comments accurate when changing the flow.

`--plan-only` skips provider creation, naming, and repairs while emitting and
validating deterministic C. `--evidence selective` requests bounded additional
CFG/P-code; basic evidence reuses Ghidra's normal result. New-format scan/upload
gates also require current quality/evidence hashes and no confirmed mismatches
unless `--allow-partial` is explicit. Unknown evidence alone is not a mismatch.
Clang supplies target-aware AST/layout checks; GCC remains a syntax fallback.
See `FIDELITY.md`. Run `test_fidelity` alongside the existing offline tests.

Every decompiled definition gets a valid, stable C identifier, including when no
model is available. Originals stay in the cache. No default size filter may drop
small or large bodies. Only confirmed import/linkage thunks are non-substantive
exclusions; failed extraction and explicit minimum-size filters create gaps.
Automatic grouping is capped at 100 functions or 256 KiB; an oversized function
stays intact. `--single-file` explicitly overrides grouping.

The default request budget is 100 provider attempts per invocation, including
retries, with one model worker. Backend access is serialized. Repairs use full
source and uniquely anchored edits, preserve operands/operations, and must improve
validation without introducing new blocking diagnostics. Two candidate rounds are
allowed per function/dependency revision across resumes. Transport/configuration
failures consume provider attempts, but do not permanently exhaust candidate rounds.
Permanent provider failures stop scheduling; three exhausted transient jobs open
the invocation's circuit. Prompt limits are bytes, not estimates of model tokens.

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
upload gates. See `IMPLEMENTATION_PLAN.md` and `BACKEND_COMPARISON.md` for evidence
and remaining export improvements.

## Configuration

Configuration is environment-based, loaded via `python-dotenv` at CLI startup.
`AI_PROVIDER` selects the provider (`huggingface`, `openai`, `anthropic`,
`ollama`, `openai-compatible`, `claude-code`, `codex`), `AI_API_KEY` /
`AI_MODEL` / `AI_BASE_URL` / `AI_CLI_PATH` configure it, and `DATABASE_PATH`,
`LOG_LEVEL`, `API_TIMEOUT`, `MAX_RETRIES`, `MAX_FUNCTION_SIZE`,
`MIN_FUNCTION_SIZE`, and `ENABLE_DEEP_ANALYSIS` tune analysis behavior.
`PARALLEL_ANALYSIS` is a legacy unused setting. Reconstruction uses
`RECONSTRUCTION_CACHE_DIR`, `RECONSTRUCTION_DEEP_ANALYSIS`, `ANALYSIS_TIMEOUT`,
`MAX_LLM_CALLS`, `LLM_WORKERS`, and the three prompt/context byte limits. Optional
Ghidra settings and the paired toolchain are documented in `GHIDRA.md`.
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
wsl bash -lc 'cd /mnt/f/Development/clawmark-py && source .venv/bin/activate && python clawmark.py --help'
```

Common invocations:

```bash
python clawmark.py analyze <binary> [--force]
python clawmark.py reconstruct <binary> -o ./out --repair off --max-llm-calls 0
python clawmark.py reconstruct <binary> -o ./out --resume --max-llm-calls 100
python clawmark.py reconstruct <binary> --backend radare2 --decompiler pdg --repair off
python clawmark.py scan <binary> [-o ./out] [--sarif out.sarif] [--strict] [--no-upload]
python clawmark.py upload ./out [--sarif out.sarif]
python clawmark.py list
python clawmark.py export <binary> [--output report.json]
python db_utils.py            # DB maintenance subcommands
python test_reconstructor.py  # fast invariant tests (no radare2, no LLM, no network)
python -m unittest test_pipeline test_backends # offline contracts
python -m unittest test_comparison # benchmark scoring contracts
CLAWMARK_TEST_GHIDRA=1 python -m unittest test_backends # requires the pinned native toolchain
python test_clawmark.py       # legacy smoke test; can make paid model calls
```

`scan` and `upload` shell out to the ZeroPath CLI, which holds its own
credentials — authenticate once with `zeropath auth <clientId> <clientSecret>`.
Both commands send source code to an external service, so do not run them
speculatively; `scan --no-upload` exercises the whole pipeline locally.

## Linting

`ruff` is the only linter/formatter, pinned in `requirements.txt`, with **no
config file** — it runs on defaults. Run `ruff check . --exclude test_files --exclude samples` and
`ruff format . --exclude test_files --exclude samples` before finishing a change. There is no CI in
this repository, so the lint pass is yours to run; do not leave new lint errors
behind.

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
normalizing that lives in `radare_analyzer.py`; the rest of the codebase consumes
already-normalized dicts. Do not scatter r2 commands or r2 output parsing into
`reconstructor.py`, `ai_analyzer.py`, or the CLI.

**LLM output is untrusted input too, but a missing answer is not a crash.** The
prompts in `ai_analyzer.py` demand strict JSON shapes; a model can still return
prose, truncated JSON, or renames that collide with C keywords or with each
other. Validate the shape at the boundary in `ai_analyzer.py` and treat a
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
load-bearing, not stylistic. The constants live in `zeropath_client.py`
(`GENERATED_CODE_MARKERS`, `EXCLUDED_DIRECTORY_NAMES`) and
`test_reconstructor.py` asserts the markers stay absent.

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

**The CLI providers must never be allowed to act as agents.** `claude` and `codex`
are agentic coding tools: by default they read and edit the working directory.
ClawMark drives them purely as text generators, so `ClaudeCodeProvider` passes
`--allowedTools ""` and `CodexProvider` passes `--sandbox read-only`. Those flags
are load-bearing, not hygiene — without them, analyzing a binary could rewrite the
ClawMark checkout the command was launched from. Both providers also use the CLIs'
native structured output (`--json-schema` / `--output-schema`) rather than asking
for JSON in the prompt, so schema conformance is enforced by the tool. If you add
a third CLI provider, disable its tools in the same commit as you add it.

A signed-out Claude CLI **hangs** rather than exiting with an error — no output at
all, not even with `--debug`. That is why `LocalCliProvider._run` always passes a
timeout, and why its timeout message points at authentication rather than just
saying "timed out". `AI_CLI_PATH` exists for the separate case of several installs
on one machine (e.g. a Linux `claude` and a Windows `claude.exe` under WSL) where
`PATH` resolves to the wrong one.

**Cost and latency are real constraints.** Emit and validate before model work.
Keep naming opt-in, full function inputs, prompt byte limits, cached decisions,
shared retry-inclusive request budgets, and the provider circuit breaker. Never
filter export coverage using an AI eligibility limit. Unknown provider usage is
unknown, including interrupted requests; a request cap is not a dollar cap and
cannot bound a CLI provider's internal model turns. Keep negative flag aliases.

**Never run untrusted binaries.** Analysis is static: radare2 opens files for
inspection only. Do not add code that executes, loads, or emulates a sample under
analysis, and do not "test" the tool by running the binaries in `test_files/`.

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
