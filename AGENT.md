Note: `AGENT.md` is the canonical agent instruction file for this repository.
The same-directory `CLAUDE.md` is a shim containing only `@AGENT.md` (Claude
Code's import syntax, which inlines this file). Keep the shim as a regular file,
NOT a symlink — symlinks check out as useless plain-text path strings on Windows
clones without `core.symlinks`.

# ClawMark Introduction

ClawMark is an AI-powered binary reverse-engineering CLI written in Python. It
drives **radare2** (over `r2pipe`) to analyze a binary, then sends the extracted
disassembly/decompilation to an **LLM provider** for interpretation. It has two
modes:

- **`analyze`** — enumerate functions, identify each function's purpose, detect
  security vulnerabilities, and store everything in a SQLite database.
- **`reconstruct`** — decompile the whole binary and emit a buildable, readable C
  source project (AI-renamed functions/variables, inferred structs and types,
  headers, Makefile/CMakeLists) whose purpose is to be fed to a source-level SAST
  scanner.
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
| `reconstructor.py` | The reconstruction pipeline: `RenameMap` (rename bookkeeping + conflict resolution), `ProjectWriter` (file grouping, header/type/globals/string generation, build files), and `Reconstructor.run()` which orchestrates the numbered steps. Also owns the C-correctness helpers every emitted identifier and literal must pass through (`sanitize_c_identifier`, `strip_r2_prefix`, `escape_c_string`, `generate_intrinsics_header`) and the exclusion sets (`CRT_FUNCTIONS`, `LIBC_GLOBALS`, `RUNTIME_DECLARED`, `IMPORT_TO_HEADER`). Largest and most intricate file in the repo. |
| `validator.py` | Syntax-checks emitted projects with `gcc -fsyntax-only` and splits diagnostics into **parse errors** (a scanner silently skips the file — real lost coverage) and **type errors** (expected in decompiled code, harmless). Renders `RECONSTRUCTION_REPORT.md`. Compile-only; never links or runs anything. |
| `manifest.py` | `MANIFEST.json` — the provenance record mapping each emitted symbol and source file back to its original radare2 name, address, and size, plus every skipped function and why. This is what makes a scan finding at `src/main.c:42` traceable to an address. |
| `zeropath_client.py` | Packaging (`git init` + commit, `README.md`, `.gitignore`) and submission via the ZeroPath CLI. Also owns `GENERATED_CODE_MARKERS` / `EXCLUDED_DIRECTORY_NAMES` — see the warning under *Domain-specific guidelines*. |
| `test_reconstructor.py` | Fast regression tests for the invariants that decide whether emitted C is usable by a scanner. Pure functions only — no radare2, no LLM, no network. |
| `database.py` | `BinaryDatabase` — SQLite schema and accessors for the `binaries`, `functions`, and `vulnerabilities` tables. |
| `db_utils.py` | Standalone DB maintenance CLI: export to JSON, prune old rows, vacuum, stats. |
| `setup.py` | **Not** a packaging file — an interactive install helper (checks Python version, installs radare2 and deps, writes `.env`). |
| `test_clawmark.py` | Smoke test: compiles a deliberately vulnerable C program with `gcc`, runs `clawmark.py analyze` on it, and checks the output. Requires `gcc` and `radare2`. |
| `.env.example` | Documents every supported environment variable. Copy to `.env`. |
| `test_files/` | Sample binaries and an extracted rootfs used for manual testing. Third-party content — do not lint, refactor, or "fix" anything under here. |

There is no `clawmark/` package directory. An abandoned package layout once left
stale `__pycache__` there; it has been deleted. Do not recreate it.

## The reconstruction pipeline

`Reconstructor.run()` is written as explicitly numbered steps (`# ── Step N ──`),
and that numbering is the spec: open binary with deep analysis → extract metadata
(imports, strings, sections, data symbols, exports, relocations, detected types,
string-flag map) → collect signatures → decompile every function → build the call
graph → build the shared AI context → AI function renaming → backfill renames →
apply renames → AI rewrite → AI type inference → read data-symbol bytes → write
the project → validate that the output parses → write `MANIFEST.json` → summary.
Keep the step comments accurate when you change the flow; they are how the next
reader (human or agent) understands the pipeline without re-deriving it.

Two steps are load-bearing in ways the code alone does not shout about. The
**backfill** step guarantees every decompiled function has an entry in the
`RenameMap` holding a legal C identifier — without it, functions the AI declines
to rename keep raw names like `sym._init`, and a dot is not valid in a C
identifier. The **validate** step is what stops a silent regression from shipping:
decompiled C is never perfect, so the question is not "is it clean" but "does it
parse", because a file that fails to parse is skipped by the scanner with no
diagnostic at all.

`scan` extends the pipeline with packaging and upload, and differs from
`reconstruct` in one deliberate way: it *requires* the AI rewrite pass to succeed.
Raw decompiler output parses poorly and wastes a scan, so when the provider is
unreachable `scan` aborts instead of uploading. `reconstruct` stays lenient.

## Configuration

Configuration is environment-based, loaded via `python-dotenv` at CLI startup.
`AI_PROVIDER` selects the provider (`huggingface`, `openai`, `anthropic`,
`ollama`, `openai-compatible`, `claude-code`, `codex`), `AI_API_KEY` /
`AI_MODEL` / `AI_BASE_URL` / `AI_CLI_PATH` configure it, and `DATABASE_PATH`,
`LOG_LEVEL`, `API_TIMEOUT`, `MAX_RETRIES`, `MAX_FUNCTION_SIZE`,
`MIN_FUNCTION_SIZE`, `ENABLE_DEEP_ANALYSIS`, `PARALLEL_ANALYSIS` tune behavior.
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
python clawmark.py reconstruct <binary> -o ./out --force [--no-rename] [--no-rewrite] [--single-file] [--decompiler auto|pdc|pdd|pdg] [--min-function-size N]
python clawmark.py scan <binary> [-o ./out] [--sarif out.sarif] [--strict] [--no-upload]
python clawmark.py upload ./out [--sarif out.sarif]
python clawmark.py list
python clawmark.py export <binary> [--output report.json]
python db_utils.py            # DB maintenance subcommands
python test_reconstructor.py  # fast invariant tests (no radare2, no LLM, no network)
python test_clawmark.py       # end-to-end smoke test (needs gcc + radare2)
```

`scan` and `upload` shell out to the ZeroPath CLI, which holds its own
credentials — authenticate once with `zeropath auth <clientId> <clientSecret>`.
Both commands send source code to an external service, so do not run them
speculatively; `scan --no-upload` exercises the whole pipeline locally.

## Linting

`ruff` is the only linter/formatter, pinned in `requirements.txt`, with **no
config file** — it runs on defaults. Run `ruff check .` and `ruff format .`
before finishing a change, and keep `test_files/` out of scope. There is no CI in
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

**Cost and latency are real constraints.** Reconstruction issues one or more LLM
calls per function, so a binary with hundreds of functions is expensive. Preserve
batching (`rename_functions_batch`), respect `MAX_FUNCTION_SIZE`, and keep the
`--no-rename` / `--no-rewrite` escape hatches working — they are how the tool
stays usable on large binaries.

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
