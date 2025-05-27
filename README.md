# ClawMark 🦅

**AI-Powered Binary Reverse Engineering Tool**

ClawMark is an automated binary analysis tool that combines the power of radare2 with artificial intelligence to identify function purposes and detect security vulnerabilities in binary files.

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

Edit the `.env` file to configure your settings:

```bash
# Hugging Face API Token (optional, for better AI models)
HUGGINGFACE_TOKEN=your_token_here

# Database settings
DATABASE_PATH=binary_analysis.db

# AI Model settings
AI_MODEL=microsoft/DialoGPT-large
```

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

### Advanced Options

```bash
# Use custom database file
python clawmark.py analyze binary.exe --db custom.db

# Provide Hugging Face token for better AI models
python clawmark.py analyze binary.exe --hf-token your_token_here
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

## AI Models

ClawMark supports various Hugging Face models:

- **microsoft/DialoGPT-large** (default)
- **microsoft/CodeBERT-base**
- **huggingface/CodeBERTa-small-v1**
- **gpt2** (fallback)

For better results, obtain a Hugging Face API token and configure it in `.env`.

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
