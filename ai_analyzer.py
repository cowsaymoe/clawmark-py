import os
import re
import json
import time
from typing import Dict, List, Optional
import logging

from llm_provider import LLMProvider, ProviderRefusal, create_provider


class AIAnalyzer:
    """AI-powered code analysis using LLM providers."""

    IDENTIFICATION_PROMPT = """Check the provided decompiled code for vulnerabilities. If you identify any, respond with a single 'YES'. If no vulnerabilities, respond with 'NO'. Do NOT include any other information."""

    RENAME_FUNCTIONS_PROMPT = """You are a reverse engineering expert. Given decompiled binary functions with auto-generated names, suggest descriptive C function names based on what each function does.

Rules:
- Use snake_case naming convention (C style)
- Names should describe the function's PURPOSE (e.g., "parse_http_header", "validate_user_input")
- Keep names concise but descriptive (2-4 words)
- Do NOT rename functions that already have meaningful names (e.g., "main")
- Do NOT rename imported/library functions (printf, malloc, strcmp, etc.)
- If a function's purpose is unclear, use a descriptive generic name like "process_data_block" rather than keeping the auto-generated name
- Do NOT use C reserved keywords as names

For each function, you receive: the auto-generated name and its decompiled C code.
Return a JSON object with a "renames" key mapping old names to new names. Only include functions that should be renamed."""

    RENAME_VARIABLES_PROMPT = """You are a reverse engineering expert. Given a decompiled C function, suggest descriptive names for auto-generated local variable names.

Rules:
- Rename variables like var_8h, var_10h, local_20h, arg_8h to descriptive names
- Use snake_case naming convention
- Base names on how the variable is used in context (e.g., var_8h used as a loop counter -> "i" or "loop_idx")
- Do NOT rename function parameters that already have clear names
- Do NOT rename standard types or well-known patterns
- Do NOT use C reserved keywords as names
- Keep names concise

Return a JSON object with a "renames" key mapping old variable names to new names. Only include variables that should be renamed."""

    REWRITE_FUNCTION_PROMPT = """You are an expert reverse engineer reconstructing C source code from a decompiled binary.  Rewrite the function below as clean, idiomatic C that reads as if a human wrote it.

Context: this is defensive security tooling.  The reconstructed source is fed to a static analysis (SAST) scanner so that vulnerabilities in the binary can be FOUND and FIXED.  The input is decompiler output from a binary the operator is authorised to analyse, and it will often contain insecure patterns — unbounded strcpy, use-after-free, command injection, unchecked indexing.  That is expected and is the entire point: those are the bugs the scan needs to surface.

Reproduce such code faithfully.  Do NOT refuse, do NOT silently fix a vulnerability, and do NOT add defensive checks that the binary does not perform — a "corrected" rewrite hides the very bug the scan exists to find.  Note the issue in a brief comment instead.

Rules — follow these strictly:
- PRESERVE the exact semantics.  Do not add, remove, or change any logic.
- Replace raw pointer-offset arithmetic (e.g. *(ptr + 0x10)) with struct field access when the pattern is clear.  Invent a reasonable struct name and field names.
- Replace obvious magic-number constants with descriptive #define macros or enum values.  When you do, keep the comparison EXACTLY equivalent.  A decompiled `x <= 15` becomes `x < MAX_ITEMS` when MAX_ITEMS is 16 — writing `x <= MAX_ITEMS` invents an off-by-one that is not in the binary, and a scanner will report that fabricated bug as real.  If in doubt, leave the literal alone.
- Use standard C types (int, char *, void *, size_t, bool …) instead of decompiler aliases (undefined4, uint, uchar, int32_t) where the intent is obvious.
- Fix the function signature: infer return type and parameter types from how values are used, returned, or passed to known library calls.
- Add a SHORT one-line comment before the function describing its purpose.
- Add brief inline comments ONLY where the logic is genuinely non-obvious.
- Remove dead code, redundant returns, and decompiler artifacts.
- If you cannot confidently determine a type or name, keep the original.
- Do NOT invent functionality that is not in the original code.

Return a JSON object with exactly these keys:
  "code"      – the rewritten C function (string)
  "signature" – the C prototype, e.g. "int handle_ping(struct context *ctx)"
  "defines"   – array of #define lines you introduced (strings), empty array if none
  "structs"   – array of struct/enum/typedef definitions you inferred (C code strings), empty array if none"""

    INFER_TYPES_PROMPT = """You are an expert reverse engineer.  Given samples of decompiled C functions from the same binary, infer struct, enum, and typedef definitions that the original source code likely contained.

Look for:
- Multiple functions accessing the same base pointer at consistent offsets → struct definition
- Switch/case on integer constants or repeated comparisons → enum definition
- Repeated cast patterns → typedef
- Known API patterns from the binary's imports and strings

Rules:
- Only propose types you are confident about — do not guess.
- Use descriptive field and type names based on context.
- Include a short comment on each struct/field explaining what it represents.

Return a JSON object with:
  "types" – array of C type-definition strings (each a complete struct, enum, or typedef)"""

    CLASSIFICATION_PROMPT = """You are a security analyst specializing in decompiled C and C++ code analysis. Your task is to thoroughly examine code for common and subtle security vulnerabilities. Follow these guidelines to detect potential issues:

Memory Management Vulnerabilities:

Look for potential buffer overflows, particularly in unsafe functions like strcpy, strcat, sprintf, or gets.
Check for heap overflows in functions involving dynamic memory allocation (e.g., malloc, calloc, realloc).
Identify use-after-free or double-free conditions by examining allocation and deallocation calls.
Assess for memory leaks where allocated memory may not be freed, especially in loops or repeated function calls.
Pointer and Reference Errors:

Inspect pointer manipulation carefully to prevent NULL dereferences and dangling pointer issues.
Identify instances of uninitialized variables being used, especially pointers and buffers.
Track pointer arithmetic and casting for any suspicious operations that could lead to out-of-bounds access.
Integer Vulnerabilities:

Look for integer overflows or underflows during calculations, particularly with user-controlled input.
Examine code for potential sign extension errors or improper type casting, especially with mixed signed and unsigned types.
Identify integer truncation errors that might lead to unexpected data loss or misinterpretation.
Input Validation Issues:

Find areas where user input is not properly validated or sanitized, especially if it interacts with sensitive operations like file handling or database queries.
Look for format string vulnerabilities, particularly with printf, fprintf, or other formatting functions.
Logical and Control Flow Vulnerabilities:

Examine conditional checks and loops for race conditions, especially in multithreaded or asynchronous code.
Identify improper error handling where sensitive operations might fail silently or without adequate logging.
Cryptographic and Security Function Usage:

Check for weak cryptographic algorithms or protocols (e.g., MD5, DES) and improper use of cryptographic libraries.
Ensure sensitive data handling complies with security standards, including encryption and secure storage.
General Best Practices:

Assess for hardcoded secrets or sensitive information within the code (passwords, tokens, keys).
Ensure file and resource access permissions are appropriately set to avoid privilege escalation.
Analyze each section of the code with these vulnerability classes in mind, noting any findings with details on the affected code lines and the potential impact.

Note: a working proof of concept should be included. For example if a buffer overflow is found, write a python script to create the input that would trigger the overflow so we can debug it.

Ignore the following:
- Insecure Use of __stack_chk_fail:
- Infinite loops
- Self-Recursive Functions without Termination:
- Unconventional System Register Access:
- Unused/Empty Functions"""

    def __init__(
        self,
        model_name: Optional[str] = "meta-llama/Llama-4-Scout-17B-16E-Instruct",
        provider: Optional[LLMProvider] = None,
        # Legacy parameters for backward compatibility
        hf_token: Optional[str] = None,
    ):
        self.model_name = model_name
        self.logger = logging.getLogger(__name__)
        self.max_retries = int(os.getenv("MAX_RETRIES", "3"))

        # Use the provided provider, or fall back to creating a HuggingFace
        # provider from hf_token for backward compatibility.
        if provider is not None:
            self.provider = provider
        else:
            timeout_raw = os.getenv("API_TIMEOUT")
            self.provider = create_provider(
                "huggingface",
                api_key=hf_token,
                timeout=int(timeout_raw) if timeout_raw else None,
            )

        # Model availability is verified lazily, on first use.  Doing it here
        # made every command pay a round-trip -- including `list`, `export` and
        # `upload`, which never call the model.  With the CLI providers that is
        # a subprocess and real spend to print rows from SQLite.
        self._verified = False

        # Vulnerability patterns to look for
        self.vulnerability_patterns = {
            "buffer_overflow": [
                r"strcpy\s*\(",
                r"strcat\s*\(",
                r"sprintf\s*\(",
                r"gets\s*\(",
                r"scanf\s*\(",
                r"memcpy\s*\(",
                r"memmove\s*\(",
            ],
            "format_string": [
                r"printf\s*\([^,]*\)",
                r"fprintf\s*\([^,]*,[^,]*\)",
                r"sprintf\s*\([^,]*,[^,]*\)",
                r"snprintf\s*\([^,]*,[^,]*,[^,]*\)",
            ],
            "integer_overflow": [
                r"malloc\s*\([^)]*\*[^)]*\)",
                r"calloc\s*\(",
                r"realloc\s*\(",
                r"alloca\s*\(",
            ],
            "use_after_free": [r"free\s*\(", r"delete\s+", r"delete\[\]"],
            "null_pointer": [r"->", r"\*\s*\w+", r"\[\s*\w+\s*\]"],
            "race_condition": [
                r"pthread_",
                r"CreateThread",
                r"mutex",
                r"lock",
                r"critical_section",
            ],
            "injection": [
                r"system\s*\(",
                r"exec\s*\(",
                r"popen\s*\(",
                r"CreateProcess",
            ],
        }

    def _call_api(self, **kwargs) -> str:
        """Call the LLM provider with retry and backoff.

        Accepts the same keyword arguments as LLMProvider.chat():
            messages, model, max_tokens, temperature, response_format.

        Returns:
            The model's text response.
        """
        # Log the request at DEBUG level
        messages = kwargs.get("messages", [])
        for msg in messages:
            self.logger.debug(
                "REQUEST [model=%s] role=%s content=\n%s",
                kwargs.get("model", "?"),
                msg.get("role", "?"),
                msg.get("content", ""),
            )

        last_error = None
        start = time.time()
        for attempt in range(self.max_retries):
            try:
                start = time.time()
                result = self.provider.chat(**kwargs)
                elapsed = time.time() - start
                self.logger.debug(
                    "RESPONSE [%.1fs] content=\n%s",
                    elapsed,
                    result,
                )
                return result
            except ProviderRefusal:
                # Deterministic: the same prompt will be refused again, so
                # retrying only burns time and quota.
                raise
            except Exception as e:
                elapsed = time.time() - start
                last_error = e
                self.logger.debug(
                    "ERROR [%.1fs] attempt=%d/%d error=%s",
                    elapsed,
                    attempt + 1,
                    self.max_retries,
                    e,
                )
                if attempt < self.max_retries - 1:
                    wait = 2**attempt
                    self.logger.warning(
                        f"API call failed (attempt {attempt + 1}/{self.max_retries}), retrying in {wait}s: {e}"
                    )
                    time.sleep(wait)
        raise last_error

    @property
    def is_available(self) -> bool:
        """Whether the model can actually be reached, verifying once on demand.

        Callers should test this rather than ``self.provider``: a provider
        object exists as soon as it is constructed, but that says nothing about
        whether the model answers.
        """
        if not self._verified:
            # Set first: a failed probe must not re-probe on every call.
            self._verified = True
            self._verify_model()
        return self.provider is not None

    def _verify_model(self):
        """Verify that the selected model is available for inference."""
        try:
            self.provider.chat(
                messages=[{"role": "user", "content": "Test connection."}],
                model=self.model_name,
                max_tokens=1,
            )
            self.logger.info(f"Successfully connected to model: {self.model_name}")
        except Exception as e:
            self.logger.warning(f"Failed to connect to {self.model_name}: {e}")
            self.logger.error(
                "Model verification failed. AI analysis will be disabled."
            )
            self.provider = None

    def set_model(self, model_name: str) -> bool:
        """Change the AI model to use for analysis."""
        if not self.is_available:
            self.logger.error("No LLM provider available")
            return False

        try:
            self.provider.chat(
                messages=[{"role": "user", "content": "Test connection."}],
                model=model_name,
                max_tokens=1,
            )
            self.model_name = model_name
            self.logger.info(f"Successfully switched to model: {model_name}")
            return True
        except Exception as e:
            self.logger.error(f"Failed to switch to model {model_name}: {e}")
            return False

    def get_current_model(self) -> str:
        """Get the currently used model name."""
        return self.model_name

    def analyze_function(self, function_data: Dict) -> Dict:
        """Analyze a function for purpose and vulnerabilities.

        Makes a single consolidated API call when the client is available,
        falling back to pattern-based detection otherwise.
        """
        disassembly = function_data.get("disassembly", "")
        function_name = function_data.get("name", "")

        if self.provider:
            result = self._analyze_function_consolidated(function_name, disassembly)
            if result:
                return result

        # Fallback to pattern-based analysis
        purpose = self._identify_function_purpose(function_name, disassembly)
        vulnerabilities = self._detect_vulnerabilities(disassembly, function_name)
        return {
            "purpose": purpose,
            "vulnerabilities": vulnerabilities,
            "ai_analysis": "",
            "confidence": self._calculate_confidence(purpose, vulnerabilities, ""),
        }

    def _analyze_function_consolidated(
        self, function_name: str, disassembly: str
    ) -> Optional[Dict]:
        """Single API call that returns purpose, vulnerabilities, and analysis."""
        try:
            max_disasm_length = 2000
            truncated_disasm = disassembly[:max_disasm_length]
            if len(disassembly) > max_disasm_length:
                truncated_disasm += "... [truncated]"

            prompt = f"""{self.CLASSIFICATION_PROMPT}

Function: {function_name}
Assembly code:
{truncated_disasm}

Respond with a JSON object containing:
1. "purpose": a one-line description of what this function does
2. "vulnerabilities": an array of objects, each with "type" (string), "severity" (integer 0-10), "description" (string), "confidence" (float 0.0-1.0)
3. "ai_analysis": a detailed security analysis as a string"""

            response_format = {
                "type": "json_schema",
                "json_schema": {
                    "type": "object",
                    "properties": {
                        "purpose": {"type": "string"},
                        "vulnerabilities": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "type": {"type": "string"},
                                    "severity": {
                                        "type": "integer",
                                        "minimum": 0,
                                        "maximum": 10,
                                    },
                                    "description": {"type": "string"},
                                    "confidence": {
                                        "type": "number",
                                        "minimum": 0.0,
                                        "maximum": 1.0,
                                    },
                                },
                                "required": [
                                    "type",
                                    "severity",
                                    "description",
                                    "confidence",
                                ],
                            },
                        },
                        "ai_analysis": {"type": "string"},
                    },
                    "required": ["purpose", "vulnerabilities", "ai_analysis"],
                },
            }

            raw = self._call_api(
                messages=[{"role": "user", "content": prompt}],
                model=self.model_name,
                max_tokens=3000,
                temperature=0.3,
                response_format=response_format,
            )

            if raw:
                parsed = json.loads(raw)
                purpose = parsed.get("purpose", "Unknown")
                vulnerabilities = parsed.get("vulnerabilities", [])
                ai_analysis = parsed.get("ai_analysis", "")
                return {
                    "purpose": purpose,
                    "vulnerabilities": vulnerabilities,
                    "ai_analysis": ai_analysis,
                    "confidence": self._calculate_confidence(
                        purpose, vulnerabilities, ai_analysis
                    ),
                }

        except Exception as e:
            self.logger.error(f"Consolidated AI analysis failed: {e}")

        return None

    def rename_functions_batch(
        self, functions_data: List[Dict], context: str = ""
    ) -> Dict[str, str]:
        """Ask AI to suggest descriptive names for a batch of auto-named functions.

        Args:
            functions_data: List of dicts with 'name' and 'code' keys.
            context: Optional binary context summary.

        Returns:
            Dict mapping old_name -> new_name for functions that should be renamed.
        """
        if not self.is_available or not functions_data:
            return {}

        try:
            # Build the prompt with all functions in the batch
            func_descriptions = []
            for func in functions_data:
                name = func.get("name", "")
                code = func.get("code", "")[:1500]  # truncate per function
                func_descriptions.append(f"### {name}\n```c\n{code}\n```")

            ctx_block = ""
            if context:
                ctx_block = f"\nBinary context:\n{context}\n"

            prompt = f"""{self.RENAME_FUNCTIONS_PROMPT}
{ctx_block}
Here are the functions to rename:

{chr(10).join(func_descriptions)}"""

            response_format = {
                "type": "json_schema",
                "json_schema": {
                    "type": "object",
                    "properties": {
                        "renames": {
                            "type": "object",
                        }
                    },
                    "required": ["renames"],
                },
            }

            raw = self._call_api(
                messages=[{"role": "user", "content": prompt}],
                model=self.model_name,
                max_tokens=2000,
                temperature=0.3,
                response_format=response_format,
            )

            if raw:
                parsed = json.loads(raw)
                renames = parsed.get("renames", {})
                # Ensure all values are strings
                return {str(k): str(v) for k, v in renames.items()}

        except Exception as e:
            self.logger.error(f"Function renaming batch failed: {e}")

        return {}

    def rename_variables(
        self, function_code: str, function_name: str, context: str = ""
    ) -> Dict[str, str]:
        """Ask AI to suggest descriptive variable names for a single function.

        Args:
            function_code: The decompiled C code of the function.
            function_name: The (possibly already renamed) function name.
            context: Optional binary context summary.

        Returns:
            Dict mapping old_var_name -> new_var_name.
        """
        if not self.is_available or not function_code:
            return {}

        try:
            ctx_block = ""
            if context:
                ctx_block = f"\nBinary context:\n{context}\n"

            prompt = f"""{self.RENAME_VARIABLES_PROMPT}
{ctx_block}
Function: {function_name}
```c
{function_code[:2000]}
```"""

            response_format = {
                "type": "json_schema",
                "json_schema": {
                    "type": "object",
                    "properties": {
                        "renames": {
                            "type": "object",
                        }
                    },
                    "required": ["renames"],
                },
            }

            raw = self._call_api(
                messages=[{"role": "user", "content": prompt}],
                model=self.model_name,
                max_tokens=1500,
                temperature=0.3,
                response_format=response_format,
            )

            if raw:
                parsed = json.loads(raw)
                renames = parsed.get("renames", {})
                return {str(k): str(v) for k, v in renames.items()}

        except Exception as e:
            self.logger.error(f"Variable renaming failed for {function_name}: {e}")

        return {}

    @staticmethod
    def _keep_type_definitions(candidates: List[str]) -> List[str]:
        """Keep only entries that really are type definitions.

        Models asked for structs and enums will happily return a variable
        declaration instead (``const char *gear[255];``). Emitted into types.h
        that redeclares an object ClawMark already declares in globals.h, which
        is a conflicting declaration. Only struct/union/enum/typedef belong here.
        """
        kept = []
        for candidate in candidates:
            text = str(candidate).strip()
            if not text:
                continue
            # Skip a leading comment block so the keyword check sees real code.
            body = re.sub(r"^\s*(/\*.*?\*/|//[^\n]*\n)+", "", text, flags=re.DOTALL)
            if re.match(r"^\s*(typedef|struct|union|enum)\b", body):
                kept.append(text)
        return kept

    @staticmethod
    def _keep_defines(candidates: List[str]) -> List[str]:
        """Keep only well-formed single #define directives."""
        kept = []
        for candidate in candidates:
            text = str(candidate).strip()
            if re.match(r"^#define\s+[A-Za-z_]\w*", text) and "\n" not in text:
                kept.append(text)
        return kept

    def rewrite_function(
        self,
        code: str,
        function_name: str,
        context: str = "",
    ) -> Optional[Dict]:
        """Ask the AI to rewrite a decompiled function as clean, idiomatic C.

        Args:
            code: The decompiled (and possibly already renamed) C code.
            function_name: Display name of the function.
            context: A short summary of the binary (name, arch, strings, imports).

        Returns:
            Dict with keys ``code``, ``signature``, ``defines``, ``structs``
            or *None* on failure.
        """
        if not self.is_available or not code:
            return None

        try:
            ctx_block = ""
            if context:
                ctx_block = f"\nBinary context:\n{context}\n"

            prompt = f"""{self.REWRITE_FUNCTION_PROMPT}
{ctx_block}
Function name: {function_name}
```c
{code[:3000]}
```"""

            response_format = {
                "type": "json_schema",
                "json_schema": {
                    "type": "object",
                    "properties": {
                        "code": {"type": "string"},
                        "signature": {"type": "string"},
                        "defines": {
                            "type": "array",
                            "items": {"type": "string"},
                        },
                        "structs": {
                            "type": "array",
                            "items": {"type": "string"},
                        },
                    },
                    "required": ["code", "signature", "defines", "structs"],
                },
            }

            raw = self._call_api(
                messages=[{"role": "user", "content": prompt}],
                model=self.model_name,
                max_tokens=4000,
                temperature=0.2,
                response_format=response_format,
            )

            if raw:
                parsed = json.loads(raw)
                # Sanity-check: the rewritten code must contain a brace (function body)
                rewritten = parsed.get("code", "")
                if "{" in rewritten and "}" in rewritten:
                    # Never let unvalidated model output reach generated C.
                    parsed["structs"] = self._keep_type_definitions(
                        parsed.get("structs", [])
                    )
                    parsed["defines"] = self._keep_defines(parsed.get("defines", []))
                    return parsed
                self.logger.warning(
                    f"AI rewrite for {function_name} returned code without braces, discarding"
                )

        except Exception as e:
            self.logger.error(f"Function rewrite failed for {function_name}: {e}")

        return None

    def infer_types(
        self,
        function_samples: List[str],
        context: str = "",
    ) -> List[str]:
        """Ask the AI to infer struct/enum/typedef definitions from decompiled code.

        Args:
            function_samples: List of decompiled function code strings.
            context: Binary context summary.

        Returns:
            List of C type-definition strings.
        """
        if not self.is_available or not function_samples:
            return []

        try:
            # Build a combined snippet, truncated to fit context window
            combined = ""
            budget = 6000
            for sample in function_samples:
                if len(combined) + len(sample) > budget:
                    break
                combined += sample + "\n\n"

            ctx_block = ""
            if context:
                ctx_block = f"\nBinary context:\n{context}\n"

            prompt = f"""{self.INFER_TYPES_PROMPT}
{ctx_block}
Decompiled function samples:
```c
{combined}
```"""

            response_format = {
                "type": "json_schema",
                "json_schema": {
                    "type": "object",
                    "properties": {
                        "types": {
                            "type": "array",
                            "items": {"type": "string"},
                        },
                    },
                    "required": ["types"],
                },
            }

            raw = self._call_api(
                messages=[{"role": "user", "content": prompt}],
                model=self.model_name,
                max_tokens=3000,
                temperature=0.2,
                response_format=response_format,
            )

            if raw:
                parsed = json.loads(raw)
                return self._keep_type_definitions(parsed.get("types", []))

        except Exception as e:
            self.logger.error(f"Type inference failed: {e}")

        return []

    def _identify_function_purpose(self, function_name: str, disassembly: str) -> str:
        """Identify the purpose of a function based on name and disassembly."""
        # Function name-based analysis
        name_patterns = {
            "main": "Main entry point",
            "init": "Initialization function",
            "cleanup": "Cleanup/finalization function",
            "malloc|alloc": "Memory allocation",
            "free|dealloc": "Memory deallocation",
            "read|input": "Input/reading function",
            "write|output|print": "Output/writing function",
            "encrypt|decrypt|hash": "Cryptographic function",
            "auth|login|verify": "Authentication function",
            "parse|process": "Data processing function",
            "copy|move|transfer": "Data transfer function",
            "validate|check|verify": "Validation function",
            "create|new|construct": "Constructor/creation function",
            "destroy|delete|destruct": "Destructor/deletion function",
            "get|retrieve|fetch": "Getter/retrieval function",
            "set|store|save": "Setter/storage function",
            "compare|equals|match": "Comparison function",
            "convert|transform|format": "Data conversion function",
            "connect|bind|listen": "Network function",
            "thread|worker|task": "Threading/concurrency function",
            "callback|handler|event": "Event handler function",
        }

        for pattern, purpose in name_patterns.items():
            if re.search(pattern, function_name.lower()):
                return purpose

        # Disassembly-based analysis
        if "call" in disassembly.lower():
            if any(
                func in disassembly.lower() for func in ["malloc", "calloc", "alloc"]
            ):
                return "Memory allocation function"
            elif any(func in disassembly.lower() for func in ["free", "delete"]):
                return "Memory deallocation function"
            elif any(
                func in disassembly.lower() for func in ["printf", "puts", "write"]
            ):
                return "Output function"
            elif any(func in disassembly.lower() for func in ["scanf", "gets", "read"]):
                return "Input function"
            elif any(func in disassembly.lower() for func in ["strcmp", "memcmp"]):
                return "Comparison function"
            elif any(
                func in disassembly.lower() for func in ["strcpy", "memcpy", "memmove"]
            ):
                return "Data copy function"

        # Check for loops (likely processing function)
        if any(
            inst in disassembly.lower()
            for inst in ["loop", "jmp", "je", "jne", "jl", "jg"]
        ):
            return "Processing/loop function"

        # Check for arithmetic operations
        if any(
            inst in disassembly.lower()
            for inst in ["add", "sub", "mul", "div", "shl", "shr"]
        ):
            return "Arithmetic/calculation function"

        return "General purpose function"

    def _detect_vulnerabilities(
        self, disassembly: str, function_name: str
    ) -> List[Dict]:
        """Detect potential security vulnerabilities."""
        vulnerabilities = []

        for vuln_type, patterns in self.vulnerability_patterns.items():
            for pattern in patterns:
                matches = re.findall(pattern, disassembly, re.IGNORECASE)
                if matches:
                    severity = self._determine_severity(vuln_type, len(matches))
                    vuln = {
                        "type": vuln_type,
                        "severity": severity,
                        "description": self._get_vulnerability_description(vuln_type),
                        "recommendation": self._get_vulnerability_recommendation(
                            vuln_type
                        ),
                        "matches": len(matches),
                        "confidence": min(0.9, len(matches) * 0.3),
                    }
                    vulnerabilities.append(vuln)

        return vulnerabilities

    def _determine_severity(self, vuln_type: str, match_count: int) -> str:
        """Determine vulnerability severity."""
        high_risk = ["buffer_overflow", "injection", "use_after_free"]
        medium_risk = ["format_string", "integer_overflow", "race_condition"]

        if vuln_type in high_risk:
            return "HIGH" if match_count > 1 else "MEDIUM"
        elif vuln_type in medium_risk:
            return "MEDIUM" if match_count > 2 else "LOW"
        else:
            return "LOW"

    def _get_vulnerability_description(self, vuln_type: str) -> str:
        """Get description for vulnerability type."""
        descriptions = {
            "buffer_overflow": "Potential buffer overflow vulnerability due to unsafe string/memory operations",
            "format_string": "Format string vulnerability that could lead to information disclosure or code execution",
            "integer_overflow": "Integer overflow vulnerability in memory allocation that could lead to heap corruption",
            "use_after_free": "Use-after-free vulnerability that could lead to memory corruption",
            "null_pointer": "Potential null pointer dereference that could cause crashes",
            "race_condition": "Race condition vulnerability in multi-threaded code",
            "injection": "Command injection vulnerability that could allow arbitrary code execution",
        }
        return descriptions.get(vuln_type, "Unknown vulnerability type")

    def _get_vulnerability_recommendation(self, vuln_type: str) -> str:
        """Get recommendation for vulnerability type."""
        recommendations = {
            "buffer_overflow": "Use safe string functions like strncpy, strncat, snprintf instead of unsafe variants",
            "format_string": "Always use format strings with proper format specifiers, avoid user-controlled format strings",
            "integer_overflow": "Validate input sizes and use safe allocation patterns with overflow checks",
            "use_after_free": "Implement proper memory management, set pointers to NULL after freeing",
            "null_pointer": "Add null pointer checks before dereferencing pointers",
            "race_condition": "Use proper synchronization mechanisms like mutexes or atomic operations",
            "injection": "Sanitize inputs and use safe API calls instead of system() or exec() family functions",
        }
        return recommendations.get(vuln_type, "Review code for security issues")

    def _calculate_confidence(
        self, purpose: str, vulnerabilities: List[Dict], ai_analysis: str
    ) -> float:
        """Calculate confidence score for the analysis."""
        confidence = 0.5  # Base confidence

        # Increase confidence based on analysis completeness
        if purpose and purpose != "Unknown":
            confidence += 0.2

        if vulnerabilities:
            confidence += 0.2

        if ai_analysis and "failed" not in ai_analysis.lower():
            confidence += 0.1

        return min(1.0, confidence)
