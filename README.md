# ClawMark 🦅

**AI-Powered Binary Reverse Engineering Tool**

ClawMark reconstructs C from binaries using headless Ghidra/PyGhidra by default,
with selective AI assistance for naming and repairs. radare2 remains available
through `--backend radare2`; the separate `analyze` command uses radare2 and an LLM
to identify function purposes and potential vulnerabilities.

It has two ways of finding bugs. **`analyze`** asks an LLM to review each function's
disassembly directly. **`reconstruct`** recovers a readable C source project from the
binary so that a *source-level* SAST scanner can analyze it — and **`scan`** takes that
one step further, submitting the recovered source to ZeroPath SAST and writing the
findings back as SARIF.

## Scanning a binary with ZeroPath

```bash
# One-time: install and authenticate the ZeroPath CLI
zeropath auth <clientId> <clientSecret>

# Decompile, recover source, upload, and write findings to SARIF
python clawmark.py scan ./firmware_daemon --sarif findings.sarif
```

After [setting up Ghidra](GHIDRA.md), this extracts and caches binary facts,
emits C using recovered names and types,
validates shared headers and source files, and uses the configured model only for
eligible diagnostic repairs. Complete output can require zero model calls. A
successful scan packages and uploads the C; `MANIFEST.json` maps findings back to
binary addresses and source line spans.

To inspect the recovered source before sending anything to an external service:

```bash
python clawmark.py scan ./firmware_daemon --no-upload
python clawmark.py upload ./firmware_daemon_reconstructed --sarif findings.sarif
```

### What lands in the output directory

| Path | What it is |
|---|---|
| `src/*.c`, `include/*.h` | Recovered C grouped by the call graph, limited to 100 functions or 256 KiB per group; oversized functions remain intact |
| `MANIFEST.json` | Maps every emitted function back to its original symbol, address, and size — and lists every function that was *not* reconstructed, with the reason |
| `RECONSTRUCTION_REPORT.md` | Whether the source parses, and what the remaining errors are |
| `DIAGNOSTICS.json` | Compiler diagnostics, including unresolved type uncertainty |
| `RECONSTRUCTION_STATUS.json` | Completed, partial, failed, or interrupted status |
| `RECONSTRUCTION_METRICS.json` | Stage times, request attempts, reported tokens/cost, and process memory observations |
| `QUALITY_REPORT.json`, `EVIDENCE.json` | Checked properties, confirmed mismatches, unknowns, and the native evidence used |
| `REPAIR_PLAN.json` | Ordered diagnostic repairs, prompt size estimates, cache state, and request ceiling |
| `TARGET.json`, `compile_commands.json` | Target ABI metadata and portable static compiler commands |
| `Makefile`, `CMakeLists.txt` | Build files, so scanners that discover sources via the build system pick everything up |

### A caveat worth understanding

Decompiled C retains type and control-flow uncertainty. Compiler validation is a
local eligibility check; it does not prove semantic equivalence or ZeroPath
recall. Blocking syntax/declaration errors and other type diagnostics are reported
separately. Discovery coverage means coverage of the backend's inventory, not proof
that the backend found every function in the binary.

`reconstruct` and `scan` return nonzero for incomplete output while retaining
artifacts. `scan` and `upload` require current validation, matching source hashes,
and complete recorded coverage. New exports also require current evidence and no
confirmed mismatches; unknown evidence is reported separately. `--allow-partial`
explicitly permits incomplete or legacy output; `--strict` remains an alias for
the default scan policy.

See [the scalability review](SCALABILITY_REVIEW.md), [implementation plan](IMPLEMENTATION_PLAN.md),
[benchmark results](BENCHMARK_RESULTS.md), and the
[radare2/Ghidra comparison](BACKEND_COMPARISON.md) for design decisions and measured limits.
The [fidelity follow-up](FIDELITY_RESULTS.md) measures the latest implementation,
including call preservation, target declarations, evidence checks, and resume performance.

## Features

🔍 **Automated Binary Analysis**
- Extracts binary metadata (architecture, format, entry points)
- Identifies and catalogs all functions
- Disassembles each function for detailed analysis

🤖 **AI-Powered Function Analysis**
- Identifies function purposes using pattern recognition and AI
- Detects common security vulnerabilities
- Provides confidence scores for analysis results

🛡️ **Security Vulnerability Detection**
- Buffer overflow vulnerabilities
- Format string vulnerabilities
- Integer overflow conditions
- Use-after-free vulnerabilities
- Null pointer dereferences
- Race conditions
- Command injection vulnerabilities

💾 **Comprehensive Database Storage**
- SQLite database for storing analysis results
- Function metadata and disassembly
- Vulnerability details with severity ratings
- Analysis history and timestamps

📊 **Rich Reporting**
- Colored terminal output with progress indicators
- JSON export functionality
- Vulnerability summaries with risk assessments
- Function analysis confidence scores

## Prerequisites

- Python 3.9 or higher
- Linux, or WSL on Windows; run project commands in the POSIX virtualenv
- Ghidra 12.1.3 PUBLIC, PyGhidra 3.1.0, and a full JDK 21 or later;
  see the [Ghidra setup guide](GHIDRA.md)
- radare2 when using `analyze` or `--backend radare2` (with a decompiler for reconstruction)
- Clang recommended for target-aware validation and evidence checks; GCC remains a syntax fallback
- A configured provider only when model work is requested

## Installation

1. **Clone or download the project**
   ```bash
   git clone <repository-url>
   cd clawmark-py
   ```

2. **Create and activate a Python environment inside Linux/WSL**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

3. **Install Ghidra and a full JDK**

   Follow [GHIDRA.md](GHIDRA.md) for the pinned toolchain, then set
   `GHIDRA_INSTALL_DIR` and `JAVA_HOME` in your environment or `.env`.

4. **Run the setup script**
   ```bash
   python setup.py
   ```

   This installs Python dependencies, including PyGhidra, creates `.env` if
   needed, and verifies the Ghidra/JDK launcher. Ghidra and the JDK are separate
   downloads. Use `python setup.py --backend radare2` to install and verify
   radare2 instead; select it explicitly when reconstructing or scanning.

## Configuration

Copy `.env.example` to `.env` and edit it. Every supported variable is documented
there; the ones you will almost certainly set are:

```bash
# Default reconstruction/scan backend
GHIDRA_INSTALL_DIR=/path/to/ghidra_12.1.3_PUBLIC
JAVA_HOME=/path/to/jdk-21

# Provider: huggingface, openai, anthropic, ollama, or openai-compatible
AI_PROVIDER=anthropic
AI_API_KEY=your_key_here
AI_MODEL=claude-sonnet-4-20250514

# Database settings
DATABASE_PATH=binary_analysis.db
```

ZeroPath credentials are **not** configured here — the ZeroPath CLI holds its own,
via `zeropath auth <clientId> <clientSecret>`.

## Usage

### Basic Analysis

Analyze a binary file:
```bash
python clawmark.py analyze /path/to/binary.exe
```

Force re-analysis of an already analyzed binary:
```bash
python clawmark.py analyze /path/to/binary.exe --force
```

### List Analyzed Binaries

View all previously analyzed binaries:
```bash
python clawmark.py list
```

### Export Results

Export analysis results to JSON:
```bash
python clawmark.py export /path/to/binary.exe
python clawmark.py export /path/to/binary.exe --output report.json
```

### Reconstruct Source Without Scanning

```bash
# Emit and validate with Ghidra/PyGhidra, without any LLM requests
python clawmark.py reconstruct /path/to/binary -o ./out --repair off --max-llm-calls 0

# Reuse extraction and accepted repairs; protect manually edited output
python clawmark.py reconstruct /path/to/binary -o ./out --resume --max-llm-calls 100

# Opt into naming, with bounded concurrent model work
python clawmark.py reconstruct /path/to/binary -o ./named --rename --llm-workers 2

# Select radare2 and its Ghidra decompiler plugin explicitly
python clawmark.py reconstruct /path/to/binary --backend radare2 --decompiler pdg --repair off
```

`reconstruct` and `scan` default to Ghidra/PyGhidra. `--decompiler` selects a
radare2 plugin and requires `--backend radare2`. When resuming an existing
radare2 export, include `--backend radare2` to reuse its extraction cache.

Naming is off by default. Repairs default to `auto`, one worker, and at most 100
provider attempts per invocation, including retries. A function/dependency revision
gets at most two repair rounds across resumes. Complete requests are capped at
48,000 UTF-8 bytes; source bodies are never truncated to fit. Oversized bodies are
exported and unresolved repairs remain visible. The configured model is retained.

`--no-rename` and `--no-rewrite` remain supported (`--no-rewrite` means
`--repair off`). `MIN_FUNCTION_SIZE` now defaults to zero; an explicit positive
floor creates recorded coverage gaps. `MAX_FUNCTION_SIZE` applies to `analyze`,
not reconstruction export.

The dedicated `.clawmark-cache/` store holds original extraction, normalized
bodies, model decisions, repair state, and native Ghidra projects. It is separate
from the findings database and exported C. Use `--cache-dir` to relocate it and
keep that same directory when resuming. Changed backend/settings invalidate
extraction; changed prompts/models invalidate dependent model work. `--force`
replaces the output directory while retaining the cache. A completed resume
revalidates C without rerunning extraction or accepted model requests.

Repair guards are deliberately conservative: header proposals can insert type
declarations, and body proposals can add missing statement terminators while
preserving operands and operations. Rejected candidates never replace the original.

Use `--plan-only` to export and validate C and write `REPAIR_PLAN.json` without
creating an LLM provider. Ghidra supplies compact native evidence during ordinary
decompilation; `--evidence selective --max-evidence-functions 25` adds bounded
CFG/P-code extraction. `QUALITY_REPORT.json` distinguishes checked properties,
confirmed mismatches, and unknowns. Confirmed mismatches block scan/upload unless
`--allow-partial` is explicit. Clang enables target-aware AST checks, with GCC
available as a syntax fallback. See [FIDELITY.md](FIDELITY.md) for setup, cache
behavior, evidence replay, and the limits of these checks.

### Advanced Options

```bash
# Use custom database file
python clawmark.py analyze binary.exe --db custom.db

# Refuse to upload if any recovered source file fails to parse
python clawmark.py scan binary.exe --strict
```

## Example Output

```
🔍 Starting analysis of: /path/to/binary.exe
📊 Extracting binary metadata...
✅ Binary metadata extracted
   📁 File: binary.exe
   📏 Size: 524288 bytes
   🏗️  Architecture: x86 32bit
   📦 Format: pe
   🎯 Entry Point: 0x401000

🔧 Extracting functions list...
✅ Found 127 functions

🤖 Starting AI analysis of functions...
Analyzing functions: 100%|████████████| 127/127 [02:15<00:00,  1.07s/func]

🎉 Analysis completed!
   ✅ Successfully analyzed 127/127 functions

📋 ANALYSIS SUMMARY
==================================================
📊 Functions analyzed: 127
⚠️  Functions with vulnerabilities: 23

🚨 VULNERABILITY SUMMARY:
   🔴 HIGH: 5
   🟡 MEDIUM: 12
   🔵 LOW: 18

🎯 TOP RISKY FUNCTIONS:
   • strcpy_unsafe (3 high-risk vulnerabilities)
   • input_handler (2 high-risk vulnerabilities)
   • buffer_process (1 high-risk vulnerabilities)
```

## Vulnerability Types Detected

| Type | Description | Severity |
|------|-------------|----------|
| **Buffer Overflow** | Unsafe string/memory operations | HIGH |
| **Format String** | User-controlled format strings | HIGH |
| **Command Injection** | Unsafe system calls | HIGH |
| **Use After Free** | Memory corruption vulnerabilities | HIGH |
| **Integer Overflow** | Arithmetic overflow in allocations | MEDIUM |
| **Race Condition** | Threading synchronization issues | MEDIUM |
| **Null Pointer** | Potential null dereferences | LOW |

## Database Schema

The tool creates a SQLite database with the following tables:

- **binaries**: Binary file metadata and analysis status
- **functions**: Function information, disassembly, and AI analysis
- **vulnerabilities**: Detailed vulnerability information with severity

## AI Providers

ClawMark talks to any of seven providers, selected with `AI_PROVIDER`.

**API providers** (billed per token against `AI_API_KEY`):

| Provider | `AI_PROVIDER` | Notes |
|---|---|---|
| Anthropic | `anthropic` | e.g. `claude-sonnet-4-20250514` |
| OpenAI | `openai` | e.g. `gpt-4o` |
| Hugging Face | `huggingface` | e.g. `meta-llama/Llama-4-Scout-17B-16E-Instruct` |
| Ollama | `ollama` | Local HTTP; no API key needed |
| OpenAI-compatible | `openai-compatible` | Any endpoint; `AI_BASE_URL` required |

**Local CLI providers** (no API key — they drive an already-installed CLI as a
subprocess and reuse whatever session it is signed in with, so usage goes against
your existing Claude or ChatGPT subscription):

| Provider | `AI_PROVIDER` | `AI_MODEL` examples | Requires |
|---|---|---|---|
| Claude Code | `claude-code` | `fable`, `sonnet`, `opus`, `haiku` | `claude` installed and signed in |
| Codex | `codex` | `gpt-5.1`, `gpt-5`, `o4-mini` | `codex login` |

```bash
# .env
AI_PROVIDER=claude-code
AI_MODEL=fable
```

Both run in an empty working directory. Claude receives `--allowedTools ""`;
Codex receives `--sandbox read-only`. Codex token accounting comes from its
structured `turn.completed` events, while the final answer is read separately.
See the [official non-interactive mode documentation](https://learn.chatgpt.com/docs/non-interactive-mode).

Two practical caveats. They are **slower** than the API providers, because every
call pays process startup on top of inference.

And a signed-out CLI can **hang** rather than fail — the Claude CLI in particular
will block indefinitely with no output when its session has expired. If calls
stall, check that the CLI works on its own first:

```bash
claude -p 'hi' </dev/null      # should answer immediately
codex login                    # if codex calls fail
```

If you have more than one install and the wrong one is first on `PATH` (a common
WSL situation, where a Linux `claude` and a Windows `claude.exe` can both exist),
point `AI_CLI_PATH` at the one you want:

```bash
AI_CLI_PATH=claude.exe
```

Reconstruction pays only for explicitly requested naming and eligible unresolved
repairs. `--max-llm-calls` caps provider invocations, including retries, rather than
setting a dollar ceiling. CLI tools may make internal requests of their own.
Unknown token usage or cost remains `null`; reported subtotals and completeness
flags distinguish partial accounting from known totals. `--repair off
--max-llm-calls 0` guarantees no new model invocation.

## Troubleshooting

### Common Issues

1. **radare2 not found**
   ```bash
   # Make sure radare2 is in your PATH
   r2 -v
   ```

2. **Permission denied on binary**
   ```bash
   # Make sure the binary file is readable
   chmod +r /path/to/binary
   ```

3. **Out of memory during AI analysis**
   ```bash
   # Try with a smaller model or increase system RAM
   # Edit AI_MODEL in .env to use a smaller model
   ```

4. **Database locked error**
   ```bash
   # Make sure no other ClawMark instances are running
   # Delete the database file if corrupted: rm binary_analysis.db
   ```

### Debug Mode

Enable detailed logging by setting the environment variable:
```bash
export LOG_LEVEL=DEBUG
python clawmark.py analyze binary.exe
```

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable
5. Submit a pull request

## License

This project is licensed under the MIT License. See LICENSE file for details.

## Disclaimer

This tool is for educational and security research purposes only. Always ensure you have proper authorization before analyzing binaries. The authors are not responsible for any misuse of this tool.

## Acknowledgments

- **radare2 team** for the excellent reverse engineering framework
- **Hugging Face** for providing powerful AI models
- **Security research community** for vulnerability pattern knowledge

---

**ClawMark** - *Sharpening the edge of binary analysis* 🦅
