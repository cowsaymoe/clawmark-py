# ClawMark 🦅

**AI-Powered Binary Reverse Engineering Tool**

ClawMark is an automated binary analysis tool that combines the power of radare2 with artificial intelligence to identify function purposes and detect security vulnerabilities in binary files.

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

This decompiles the binary, uses an LLM to recover names and types, checks that the
emitted C actually parses, commits it as a git repository, and uploads it. Every
finding can be traced back to a binary address through the `MANIFEST.json` written
alongside the source.

To inspect the recovered source before sending anything to an external service:

```bash
python clawmark.py scan ./firmware_daemon --no-upload
python clawmark.py upload ./firmware_daemon_reconstructed --sarif findings.sarif
```

### What lands in the output directory

| Path | What it is |
|---|---|
| `src/*.c`, `include/*.h` | The recovered source, grouped into files by call-graph connectivity |
| `MANIFEST.json` | Maps every emitted function back to its original symbol, address, and size — and lists every function that was *not* reconstructed, with the reason |
| `RECONSTRUCTION_REPORT.md` | Whether the source parses, and what the remaining errors are |
| `Makefile`, `CMakeLists.txt` | Build files, so scanners that discover sources via the build system pick everything up |

### A caveat worth understanding

Decompilers recover control flow far more reliably than they recover types, so the
output contains approximate types and occasional artifacts. That is expected and
does not stop a scanner from working: what matters is whether a file *parses*, since
an unparseable file is skipped silently. `RECONSTRUCTION_REPORT.md` reports those two
categories separately for exactly this reason.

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

- Python 3.8 or higher
- radare2 (r2pipe)
- Internet connection (for AI model downloads)

## Installation

1. **Clone or download the project**
   ```bash
   git clone <repository-url>
   cd clawmark-py
   ```

2. **Run the setup script**
   ```bash
   python setup.py
   ```
   
   This will:
   - Check Python version
   - Install radare2 (on Linux/macOS) or provide instructions (Windows)
   - Install Python dependencies
   - Create configuration file

3. **Manual radare2 installation (Windows)**
   ```bash
   # Using chocolatey
   choco install radare2
   
   # Or download from: https://github.com/radareorg/radare2/releases
   ```

## Configuration

Copy `.env.example` to `.env` and edit it. Every supported variable is documented
there; the ones you will almost certainly set are:

```bash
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
python clawmark.py reconstruct /path/to/binary --output ./out --force

# Cheap pass over a large binary: skip the AI passes
python clawmark.py reconstruct /path/to/binary --no-rename --no-rewrite

# Recover smaller functions than the default 8-byte floor
python clawmark.py reconstruct /path/to/binary --min-function-size 4
```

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

Both are driven strictly as text generators — tool use is disabled
(`--allowedTools ""` / `--sandbox read-only`), so they cannot read or modify
anything on disk while ClawMark is using them.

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

Reconstruction issues at least one LLM call per function, so a binary with hundreds
of functions is expensive. `--no-rename` and `--no-rewrite` skip the AI passes when
you need a cheap pass over a large binary — though the output is markedly rougher,
which is why `scan` requires the rewrite pass.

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
