import os
import re
import json
import time
import requests
from typing import Dict, List, Optional, Tuple
import logging
from huggingface_hub import InferenceClient

class AIAnalyzer:
    """AI-powered code analysis using Hugging Face Inference API."""

    IDENTIFICATION_PROMPT = """Check the provided decompiled code for vulnerabilities. If you identify any, respond with a single 'YES'. If no vulnerabilities, respond with 'NO'. Do NOT include any other information."""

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


    def __init__(self, model_name: Optional[str] = "meta-llama/Llama-4-Scout-17B-16E-Instruct", hf_token: Optional[str] = None):
        self.model_name = model_name
        self.hf_token = hf_token
        self.logger = logging.getLogger(__name__)
        self.api_timeout = int(os.getenv('API_TIMEOUT', '30'))
        self.max_retries = int(os.getenv('MAX_RETRIES', '3'))

        self.client = InferenceClient(
            token=hf_token,
            provider='fireworks-ai',
            timeout=self.api_timeout,
        ) if hf_token else InferenceClient(timeout=self.api_timeout)
        
        # Available models for code analysis
        self.available_models = [
            self.model_name,
            "meta-llama/Llama-4-Maverick-17B-128E-Instruct",
            "deepseek-ai/DeepSeek-R1",
        ]
        
        # Verify model availability
        self._verify_model()
        
        # Vulnerability patterns to look for
        self.vulnerability_patterns = {
            'buffer_overflow': [
                r'strcpy\s*\(',
                r'strcat\s*\(',
                r'sprintf\s*\(',
                r'gets\s*\(',
                r'scanf\s*\(',
                r'memcpy\s*\(',
                r'memmove\s*\('
            ],
            'format_string': [
                r'printf\s*\([^,]*\)',
                r'fprintf\s*\([^,]*,[^,]*\)',
                r'sprintf\s*\([^,]*,[^,]*\)',
                r'snprintf\s*\([^,]*,[^,]*,[^,]*\)'
            ],
            'integer_overflow': [
                r'malloc\s*\([^)]*\*[^)]*\)',
                r'calloc\s*\(',
                r'realloc\s*\(',
                r'alloca\s*\('
            ],
            'use_after_free': [
                r'free\s*\(',
                r'delete\s+',
                r'delete\[\]'
            ],
            'null_pointer': [
                r'->',
                r'\*\s*\w+',
                r'\[\s*\w+\s*\]'
            ],
            'race_condition': [
                r'pthread_',
                r'CreateThread',
                r'mutex',
                r'lock',
                r'critical_section'
            ],
            'injection': [
                r'system\s*\(',
                r'exec\s*\(',
                r'popen\s*\(',
                r'CreateProcess'
            ]        }
    
    def _call_api(self, **kwargs):
        """Call the inference API with retry and backoff."""
        last_error = None
        for attempt in range(self.max_retries):
            try:
                return self.client.chat.completions.create(**kwargs)
            except Exception as e:
                last_error = e
                if attempt < self.max_retries - 1:
                    wait = 2 ** attempt
                    self.logger.warning(f"API call failed (attempt {attempt + 1}/{self.max_retries}), retrying in {wait}s: {e}")
                    time.sleep(wait)
        raise last_error

    def _verify_model(self):
        """Verify that the selected model is available for inference."""
        try:
            # Test a simple inference call to verify model access
            test_response = self.client.chat.completions.create(
                messages=[
                    {"role": "user", "content": "Test connection to AI model."}
                ], 
                model=self.model_name,
                max_tokens=1
            )
            self.logger.info(f"Successfully connected to model: {self.model_name}")
        except Exception as e:
            self.logger.warning(f"Failed to connect to {self.model_name}: {e}")
            # Try fallback models
            for fallback_model in self.available_models:
                if fallback_model != self.model_name:
                    try:
                        self.client.chat.completions.create(
                            messages=[
                                {"role": "user", "content": "Test connection to AI model."}
                            ],
                            model=fallback_model,
                            max_tokens=1
                        )
                        self.model_name = fallback_model
                        self.logger.info(f"Using fallback model: {fallback_model}")
                        return
                    except Exception:
                        continue
            self.logger.error("No available models found. AI analysis will be disabled.")
            self.client = None
    
    def set_model(self, model_name: str) -> bool:
        """Change the AI model to use for analysis."""
        if not self.client:
            self.logger.error("No inference client available")
            return False
            
        try:
            # Test the new model
            test_response = self.client.chat.completions.create(
                messages=[
                    {"role": "user", "content": "Test connection to AI model."}
                ], 
                model=model_name,
                max_tokens=1
            )
            self.model_name = model_name
            self.logger.info(f"Successfully switched to model: {model_name}")
            return True
        except Exception as e:
            self.logger.error(f"Failed to switch to model {model_name}: {e}")
            return False
    
    def get_available_models(self) -> List[str]:
        """Get list of available models for code analysis."""
        return self.available_models.copy()
    
    def get_current_model(self) -> str:
        """Get the currently used model name."""
        return self.model_name

    def analyze_function(self, function_data: Dict) -> Dict:
        """Analyze a function for purpose and vulnerabilities.

        Makes a single consolidated API call when the client is available,
        falling back to pattern-based detection otherwise.
        """
        disassembly = function_data.get('disassembly', '')
        function_name = function_data.get('name', '')

        if self.client:
            result = self._analyze_function_consolidated(function_name, disassembly)
            if result:
                return result

        # Fallback to pattern-based analysis
        purpose = self._identify_function_purpose(function_name, disassembly)
        vulnerabilities = self._detect_vulnerabilities(disassembly, function_name)
        return {
            'purpose': purpose,
            'vulnerabilities': vulnerabilities,
            'ai_analysis': '',
            'confidence': self._calculate_confidence(purpose, vulnerabilities, '')
        }

    def _analyze_function_consolidated(self, function_name: str, disassembly: str) -> Optional[Dict]:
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
                                    "severity": {"type": "integer", "minimum": 0, "maximum": 10},
                                    "description": {"type": "string"},
                                    "confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0}
                                },
                                "required": ["type", "severity", "description", "confidence"]
                            }
                        },
                        "ai_analysis": {"type": "string"}
                    },
                    "required": ["purpose", "vulnerabilities", "ai_analysis"]
                }
            }

            response = self._call_api(
                messages=[{"role": "user", "content": prompt}],
                model=self.model_name,
                max_tokens=3000,
                temperature=0.3,
                stream=False,
                response_format=response_format
            )

            if response:
                raw = response.choices[0].message['content'].strip()
                parsed = json.loads(raw)
                purpose = parsed.get('purpose', 'Unknown')
                vulnerabilities = parsed.get('vulnerabilities', [])
                ai_analysis = parsed.get('ai_analysis', '')
                return {
                    'purpose': purpose,
                    'vulnerabilities': vulnerabilities,
                    'ai_analysis': ai_analysis,
                    'confidence': self._calculate_confidence(purpose, vulnerabilities, ai_analysis)
                }

        except Exception as e:
            self.logger.error(f"Consolidated AI analysis failed: {e}")

        return None
        
    def _identify_function_purpose_ai(self, function_name: str, disassembly: str) -> str:
        """Identify the purpose of a function using AI analysis."""
        if not self.client:
            return "AI analysis not available"
        
        try:
            # Truncate disassembly to fit model context
            max_disasm_length = 2000  # Keep reasonable length for inference API
            truncated_disasm = disassembly[:max_disasm_length]
            if len(disassembly) > max_disasm_length:
                truncated_disasm += "... [truncated]"
            
            # Create a focused prompt for code analysis
            prompt = f"""You are a security expert analyzing assembly code. Analyze this function for purpose and functionality. Give a concise description of its purpose.

Function: {function_name}
Assembly code:
{truncated_disasm}

Provide a concise analysis focusing on purpose and functionality:"""
            
            # Use Hugging Face inference API
            response = self._call_api(
                messages=[
                    {"role": "user", "content": prompt}
                ],
                model=self.model_name,
                max_tokens=2000,
                temperature=0.3,
                stream=False,
                response_format={
                    "type": "text",
                }
            )
            
            if response:
                messages = response.choices
                # combine all the responses if there are multiple
                analysis = "\n".join([msg.message['content'].strip() for msg in messages])

                return analysis if analysis else self._identify_function_purpose(function_name, disassembly)
            
        except Exception as e:
            self.logger.error(f"AI analysis failed: {e}")
            return f"AI analysis failed: {str(e)}"
        
        return self._identify_function_purpose(function_name, disassembly)
    
    def _identify_function_purpose(self, function_name: str, disassembly: str) -> str:
        """Identify the purpose of a function based on name and disassembly."""
        # Function name-based analysis
        name_patterns = {
            'main': 'Main entry point',
            'init': 'Initialization function',
            'cleanup': 'Cleanup/finalization function',
            'malloc|alloc': 'Memory allocation',
            'free|dealloc': 'Memory deallocation',
            'read|input': 'Input/reading function',
            'write|output|print': 'Output/writing function',
            'encrypt|decrypt|hash': 'Cryptographic function',
            'auth|login|verify': 'Authentication function',
            'parse|process': 'Data processing function',
            'copy|move|transfer': 'Data transfer function',
            'validate|check|verify': 'Validation function',
            'create|new|construct': 'Constructor/creation function',
            'destroy|delete|destruct': 'Destructor/deletion function',
            'get|retrieve|fetch': 'Getter/retrieval function',
            'set|store|save': 'Setter/storage function',
            'compare|equals|match': 'Comparison function',
            'convert|transform|format': 'Data conversion function',
            'connect|bind|listen': 'Network function',
            'thread|worker|task': 'Threading/concurrency function',
            'callback|handler|event': 'Event handler function'
        }
        
        for pattern, purpose in name_patterns.items():
            if re.search(pattern, function_name.lower()):
                return purpose
        
        # Disassembly-based analysis
        if 'call' in disassembly.lower():
            if any(func in disassembly.lower() for func in ['malloc', 'calloc', 'alloc']):
                return 'Memory allocation function'
            elif any(func in disassembly.lower() for func in ['free', 'delete']):
                return 'Memory deallocation function'
            elif any(func in disassembly.lower() for func in ['printf', 'puts', 'write']):
                return 'Output function'
            elif any(func in disassembly.lower() for func in ['scanf', 'gets', 'read']):
                return 'Input function'
            elif any(func in disassembly.lower() for func in ['strcmp', 'memcmp']):
                return 'Comparison function'
            elif any(func in disassembly.lower() for func in ['strcpy', 'memcpy', 'memmove']):
                return 'Data copy function'
        
        # Check for loops (likely processing function)
        if any(inst in disassembly.lower() for inst in ['loop', 'jmp', 'je', 'jne', 'jl', 'jg']):
            return 'Processing/loop function'
        
        # Check for arithmetic operations
        if any(inst in disassembly.lower() for inst in ['add', 'sub', 'mul', 'div', 'shl', 'shr']):
            return 'Arithmetic/calculation function'
        
        return 'General purpose function'
    
    def _detect_vulnerabilities_ai(self, disassembly: str, function_name: str) -> List[Dict]:
        """Detect potential security vulnerabilities."""
        if not self.client:
            return self._detect_vulnerabilities(disassembly, function_name)

        try:
            # Truncate disassembly to fit model context
            max_disasm_length = 2000  # Keep reasonable length for inference API
            truncated_disasm = disassembly[:max_disasm_length]
            if len(disassembly) > max_disasm_length:
                truncated_disasm += "... [truncated]"

            # Create a focused prompt for code analysis
            prompt = f"""You are a security expert analyzing assembly code. Analyze this function for vulnerabilities.

Function: {function_name}
Assembly code:
{truncated_disasm}

Provide a list of possible CWE vulnerabilities and a brief description:"""


            response_format = {
                "type": "json_schema",
                "json_schema": {
                    "type": "object",
                    "properties": {
                        "risk": {
                            "type": "integer",
                            "description": "Risk level of the function (1-5)",
                            "minimum": 1,
                            "maximum": 5
                        },
                        "vulnerabilities": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "type": {"type": "string", "description": "Type of vulnerability"},
                                    "severity": {
                                        "type": "integer",
                                        "description": "Severity level of the vulnerability (0-10)",
                                        "minimum": 0,
                                        "maximum": 10
                                    },
                                    "description": {"type": "string", "description": "Description of the vulnerability"},
                                    "confidence": {
                                        "type": "number",
                                        "description": "Confidence level of the vulnerability detection (0.0-1.0)",
                                        "minimum": 0.0,
                                        "maximum": 1.0
                                    }
                                },
                                "required": ["type", "severity", "description", "confidence"]
                            }
                        }
                    },
                    "required": ["risk", "vulnerabilities"]
                }
            }

            # Use Hugging Face inference API
            response = self._call_api(
                messages=[
                    {"role": "user", "content": prompt}
                ],
                model=self.model_name,
                max_tokens=2000,
                temperature=0.3,
                stream=False,
                response_format=response_format
            )

            if response:
                messages = response.choices
                raw = messages[0].message['content'].strip()
                parsed = json.loads(raw)
                vulns = parsed.get('vulnerabilities', [])
                if vulns:
                    return vulns

        except Exception as e:
            self.logger.error(f"AI vulnerability detection failed: {e}")

        return self._detect_vulnerabilities(disassembly, function_name)
    
    def _detect_vulnerabilities(self, disassembly: str, function_name: str) -> List[Dict]:
        """Detect potential security vulnerabilities."""
        vulnerabilities = []
        
        for vuln_type, patterns in self.vulnerability_patterns.items():
            for pattern in patterns:
                matches = re.findall(pattern, disassembly, re.IGNORECASE)
                if matches:
                    severity = self._determine_severity(vuln_type, len(matches))
                    vuln = {
                        'type': vuln_type,
                        'severity': severity,
                        'description': self._get_vulnerability_description(vuln_type),
                        'recommendation': self._get_vulnerability_recommendation(vuln_type),
                        'matches': len(matches),
                        'confidence': min(0.9, len(matches) * 0.3)
                    }
                    vulnerabilities.append(vuln)
        
        return vulnerabilities
    
    def _determine_severity(self, vuln_type: str, match_count: int) -> str:
        """Determine vulnerability severity."""
        high_risk = ['buffer_overflow', 'injection', 'use_after_free']
        medium_risk = ['format_string', 'integer_overflow', 'race_condition']
        
        if vuln_type in high_risk:
            return 'HIGH' if match_count > 1 else 'MEDIUM'
        elif vuln_type in medium_risk:
            return 'MEDIUM' if match_count > 2 else 'LOW'
        else:
            return 'LOW'
    
    def _get_vulnerability_description(self, vuln_type: str) -> str:
        """Get description for vulnerability type."""
        descriptions = {
            'buffer_overflow': 'Potential buffer overflow vulnerability due to unsafe string/memory operations',
            'format_string': 'Format string vulnerability that could lead to information disclosure or code execution',
            'integer_overflow': 'Integer overflow vulnerability in memory allocation that could lead to heap corruption',
            'use_after_free': 'Use-after-free vulnerability that could lead to memory corruption',
            'null_pointer': 'Potential null pointer dereference that could cause crashes',
            'race_condition': 'Race condition vulnerability in multi-threaded code',
            'injection': 'Command injection vulnerability that could allow arbitrary code execution'
        }
        return descriptions.get(vuln_type, 'Unknown vulnerability type')
    
    def _get_vulnerability_recommendation(self, vuln_type: str) -> str:
        """Get recommendation for vulnerability type."""
        recommendations = {
            'buffer_overflow': 'Use safe string functions like strncpy, strncat, snprintf instead of unsafe variants',
            'format_string': 'Always use format strings with proper format specifiers, avoid user-controlled format strings',
            'integer_overflow': 'Validate input sizes and use safe allocation patterns with overflow checks',
            'use_after_free': 'Implement proper memory management, set pointers to NULL after freeing',
            'null_pointer': 'Add null pointer checks before dereferencing pointers',
            'race_condition': 'Use proper synchronization mechanisms like mutexes or atomic operations',
            'injection': 'Sanitize inputs and use safe API calls instead of system() or exec() family functions'
        }
        return recommendations.get(vuln_type, 'Review code for security issues')
    
    def _generate_ai_analysis(self, function_name: str, disassembly: str) -> str:
        """Generate AI-powered analysis of the function using Hugging Face Inference API."""
        if not self.client:
            return "AI analysis not available"
        
        try:
            # Truncate disassembly to fit model context
            max_disasm_length = 2000  # Keep reasonable length for inference API
            truncated_disasm = disassembly[:max_disasm_length]
            if len(disassembly) > max_disasm_length:
                truncated_disasm += "... [truncated]"
            
            # Create a focused prompt for code analysis
            basic_prompt = f"""You are a security expert analyzing assembly code. Analyze this function for:
1. Purpose and functionality
2. Security vulnerabilities 
3. Potential risks"""
            prompt = f"""{self.CLASSIFICATION_PROMPT}

Function: {function_name}
Assembly code:
{truncated_disasm}

Provide a concise analysis focusing on security implications:"""
            
            
            # Use Hugging Face inference API
            response = self._call_api(
                messages=[
                    {"role": "user", "content": prompt}
                ],
                model=self.model_name,
                max_tokens=2000,
                temperature=0.3,
                stream=False,
                response_format={
                    "type": "text",
                }
            )
            
            if response:
                messages = response.choices
                # combine all the responses if there are multiple
                analysis = "\n".join([msg.message['content'].strip() for msg in messages])

                return analysis if analysis else "No analysis generated"
            
        except Exception as e:
            self.logger.error(f"AI analysis failed: {e}")
            return f"AI analysis failed: {str(e)}"
        
        return "No AI analysis available"
    
    def _calculate_confidence(self, purpose: str, vulnerabilities: List[Dict], ai_analysis: str) -> float:
        """Calculate confidence score for the analysis."""
        confidence = 0.5  # Base confidence
        
        # Increase confidence based on analysis completeness
        if purpose and purpose != 'Unknown':
            confidence += 0.2
        
        if vulnerabilities:
            confidence += 0.2
        
        if ai_analysis and "failed" not in ai_analysis.lower():
            confidence += 0.1
        
        return min(1.0, confidence)
