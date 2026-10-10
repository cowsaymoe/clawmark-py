# Function and variable naming

Naming is enabled by default for `reconstruct` and `scan`. Ghidra or radare2
still supplies the code. The model returns proposed names, which ClawMark validates
and applies consistently to definitions, declarations, calls, and local uses.
Meaningful native function names are preserved. Suggested names describe inferred
roles; they are not a claim that the original source identifiers were recovered.

```bash
# Native extraction, batched naming, diagnostic repairs, then ZeroPath submission
python clawmark.py scan samples/3cxsbc

# Same reconstruction locally, without uploading
python clawmark.py scan samples/3cxsbc --no-upload

# Reuse extraction and completed naming decisions; continue within another budget
python clawmark.py reconstruct samples/3cxsbc --resume --max-llm-calls 100

# Native names, no new model requests
python clawmark.py reconstruct samples/3cxsbc --no-rename --repair off --max-llm-calls 0
```

`--repair off` alone leaves naming enabled. `--max-llm-calls 0` prevents all new
model invocations, while allowing already cached names to be reused when naming
is enabled. `--no-rename` skips both new naming requests and cached AI names.
`--plan-only` continues to skip all naming and repair work.

Native extraction completeness and shared headers are checked before new naming
requests. If any substantive function failed to decompile, the default run makes
no new naming or repair requests and retains the incomplete export for inspection.
Matching cached names are still applied. After fixing native extraction, `--resume`
retries the missing functions and reuses decisions whose code and native context
are unchanged. Only an explicit `--allow-partial` permits new model work despite
known native extraction gaps.

## How batches work

Each packet contains multiple complete function bodies, their stable identities,
the eligible variables belonging to each function, and bounded native context.
Repeated ABI, type, and import records are shared once per batch, with each
function retaining references to its own context records.
The response contains a function name and a variable mapping for each identity.
There is no separate variable request after the function naming pass.

Batches follow the existing dependency ordering and fit all of these limits:

| Setting | Default | Meaning |
|---|---:|---|
| `NAMING_BATCH_FUNCTIONS` | 64 | Maximum complete functions in one request. |
| `MAX_PROMPT_BYTES` | 48,000 | Complete UTF-8 request, including the schema, context, and JSON envelopes. |
| `NAMING_MAX_OUTPUT_TOKENS` | 8,000 | Response-size estimate used to split batches; also the response token cap requested from API providers. |
| `MAX_CONTEXT_BYTES` | 8,000 | Context ceiling; naming uses at most 1,536 bytes per function within this ceiling. |
| `LLM_WORKERS` / `--llm-workers` | 1 | Maximum concurrently active batches. |
| `MAX_LLM_CALLS` / `--max-llm-calls` | 100 | Shared attempt budget for naming and repairs, including retries. |

Response sizing is a heuristic. If a provider reports truncated output, it is
rejected. Bodies too large for a complete naming request remain fully exported
with their native names, and the naming report records the omission. A request
budget does not guarantee every function will be named in one invocation.

Results are cached per function, model, prompt, complete code, and native context.
An application `main` identified from native startup evidence gets an early
naming batch for its local variables; its function name stays `main`.
Changing batch size or membership reuses completed decisions. Missing results,
invalid result structures, and provider failures do not become permanent empty
cache entries. A valid decision to keep an uncertain name is cached.

## Claude Code and Codex

The same batch is supplied on stdin to one `claude -p` or `codex exec` invocation.
It can name many functions and their variables in that run. Native structured
output supplies the mapping; ClawMark performs the source edits and validation.
The CLI runs in a temporary working directory, using the existing configured
model and signed-in CLI session.

Claude runs with built-in and MCP tools disabled (`--tools ""` and
`--disallowedTools "mcp__*"`); Codex uses its read-only sandbox. The model
returns names and ClawMark applies them to the source.

This uses [Claude Code's structured output](https://code.claude.com/docs/en/headless#get-structured-output)
and [Codex's non-interactive structured output](https://learn.chatgpt.com/docs/non-interactive-mode#create-structured-outputs-with-a-schema).
CLI tools can perform internal model turns and do not expose the API response
token cap. One invocation therefore is not necessarily one internal model call,
and the attempt limit is not a dollar limit. Reported usage remains available in
`RECONSTRUCTION_METRICS.json`.

## When no names were applied

Check the Naming and Model request failures sections of
`RECONSTRUCTION_REPORT.md`. `reviewed_functions: 0` with failed requests means
the model did not review any functions, even if native reconstruction completed.
The scan gate measures binary coverage and syntax; it does not require naming
coverage.

An expired Claude OAuth session can return a JSON error and exit immediately.
ClawMark stops scheduling model work after the first authentication failure and
shows the recovery instruction in the console, report, and metrics. It does not
store raw authentication payloads. Renew the session in the same WSL/Linux shell
used to run ClawMark, then resume:

```bash
claude auth login
python clawmark.py reconstruct samples/3cxsbc --resume
```

For `AI_PROVIDER=codex`, use `codex login`. If `AI_CLI_PATH` selects another
installation, authenticate that executable. Authentication errors do not cache
empty naming decisions: `--resume` reuses extraction and retries unfinished
naming batches. The default 100-attempt budget still applies; repeat the resume
command to continue if the naming report shows unprocessed functions.

For GPT-6 Sol with max reasoning through the Codex CLI:

```dotenv
AI_PROVIDER=codex
AI_MODEL=gpt-6-sol
CODEX_REASONING_EFFORT=max
API_TIMEOUT=300
```

Use a current Codex CLI and set `AI_CLI_PATH` if the executable on `PATH` is
older or belongs to another installation. With API-key login, leave
`CODEX_CYBER_ACCESS_PROGRAM` unset. Codex then uses server defaults: GPT-6 Sol
receives Daybreak Blue when the API key's organization and project have the
required access. The CLI rejects an explicit `--cyber-access-program` selection
for API-key sessions. With ChatGPT login, `CODEX_CYBER_ACCESS_PROGRAM=daybreak_blue`
selects the program explicitly, subject to the account's access. See the
[OpenAI Daybreak guide](https://developers.openai.com/api/docs/guides/daybreak).

The OpenAI API provider also supports an explicit Daybreak selection:

```dotenv
AI_PROVIDER=openai
AI_API_KEY=your_openai_api_key
AI_MODEL=gpt-6-sol
AI_REASONING_EFFORT=max
AI_CYBER_ACCESS_PROGRAM=daybreak_blue
API_TIMEOUT=300
```

These OpenAI overrides select the Responses API, retain strict naming schemas,
and report cached and reasoning tokens. `API_TIMEOUT` allows longer reasoning
requests; `max_output_tokens` includes reasoning and visible output. Daybreak
must be enabled for the API key's organization/project. See the
[OpenAI Daybreak guide](https://developers.openai.com/api/docs/guides/daybreak).
Configuration failures stop after one attempt and show a safe recovery hint.

Long batches report progress while waiting for the CLI. On interruption, new
attempts and retries stop; responses from already running batches are retained
before exit. A failed or interrupted resume preserves the previous completed
export until a replacement is ready. Usage for the interrupted invocation stays
in the reconstruction cache.

Login and model availability are separate checks. If the provider rejects the
selected model, ClawMark stops after one attempt and reports an `AI_MODEL` hint.
For example, the pinned Claude Fable 5.1 ID is `claude-fable-5-1`, not
`claude-fable-5.1`; the `fable` CLI alias also selects that model on the direct
Anthropic provider. Verify exact IDs and account access in the
[Claude model reference](https://code.claude.com/docs/en/model-config). ClawMark
does not silently select a different model after an invalid configuration.

## Output location and reports

The default for this example is `output/3cxsbc_reconstructed/`. All contents of
the repository's `output/` directory are ignored by Git. `-o` overrides the path;
existing output directories are not moved automatically. For an older output:

```bash
python clawmark.py reconstruct samples/3cxsbc -o ./3cxsbc_reconstructed --resume
```

Use the same cache directory that owns that output. Naming summaries are recorded
in `MANIFEST.json`, `RECONSTRUCTION_METRICS.json`, and `RECONSTRUCTION_REPORT.md`.
They distinguish eligible, cached, reviewed, renamed, and unprocessed functions.
Naming coverage is separate from extraction and syntax coverage; a completed
reconstruction can retain names where the evidence or request budget was insufficient.

## Function bodies, types, and `main`

Naming changes identifiers. Native recovery also restores types lost during C
export: generic indirect-call casts use Ghidra's call argument/return types when
the call can be identified unambiguously, and typed global lvalues refer to the
same exported byte storage. Source token replacements require the original C
digest and exact offsets. Missing object contents or extents remain external.
Compile-time size checks prevent a recovered C global type from silently
reading a different extent than the native storage.

Ghidra parameter recovery now runs by default before export. Compatible native
tail exits can also restore return values from otherwise untyped wrappers.
Callback parameters and globals require consistent native call signatures.
Unnamed input stack pointers use the symbolic frame base only when native token
identity and target pointer width agree; other register placeholders stay visible.
Imported function references are resolved by native address before any byte
placeholder is emitted, including C++ exception destructors and plain C callbacks.
These passes use no model requests; they can change naming inputs, so a resume
reuses only decisions that still match the complete revised code and context.

For ELF startup, ClawMark can name the function passed to `__libc_start_main`
as `main` when the entry routine, native call, source token, and referenced
function address agree. It preserves the native body and ABI types, including
byte arithmetic on an argument-vector address. This does not synthesize a
standard `int main(int argc, char **argv)` wrapper. Other runtimes need their own
evidence-supported startup recovery.
The entry address comes from the ELF header, including on ARM64 where Ghidra
may not assign the x86 startup calling convention.

`native_recovery` in the manifest and metrics records these transformations;
individual roles also appear in function records. The reports retain remaining
C type/signature diagnostics, and `strict_success` is false while any compiler
diagnostic remains. A local parseability pass does not establish a clean build,
source equivalence, or ZeroPath's analysis coverage.

The model repair pass has a narrower role: it can add supported declarations
to headers or missing statement terminators to bodies. It cannot restore every
optimized-away construct or guess absent call arguments. Unsupported type
conflicts remain visible in `DIAGNOSTICS.json` and `REPAIR_PLAN.json`.

See the [WSL verification on two real binaries](../benchmarks/WSL_RECONSTRUCTION_VERIFICATION.md)
for emitted-name checks, native recovery results, request usage, and cached timings.
