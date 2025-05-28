import os
import re
import json
from typing import Dict, List, Optional, Tuple
from transformers import AutoTokenizer, AutoModelForCausalLM, pipeline
import torch
import logging
from huggingface_hub import login


class AIAnalyzer:
    """AI-powered code analysis using Hugging Face models."""
    
    def __init__(self, model_name: str = "microsoft/DialoGPT-large", hf_token: Optional[str] = None):
        self.model_name = model_name
        self.tokenizer = None
        self.model = None
        self.pipeline = None
        self.logger = logging.getLogger(__name__)
        
        # Login to Hugging Face if token provided
        if hf_token:
            login(token=hf_token)
        
        self.load_model()
        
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
            ]
        }
    
    def load_model(self):
        """Load the Hugging Face model and tokenizer."""
        try:
            self.logger.info(f"Loading model: {self.model_name}")
            
            # Try to use a code-specific model if available
            available_models = [
                "deepseek-ai/DeepSeek-R1",
                "meta-llama/Llama-4-Maverick-17B-128E-Instruct"
            ]
            
            model_to_use = self.model_name
            for model in available_models:
                try:
                    self.tokenizer = AutoTokenizer.from_pretrained(model)
                    model_to_use = model
                    break
                except:
                    continue
            
            if not self.tokenizer:
                # Fallback to a basic model
                self.tokenizer = AutoTokenizer.from_pretrained("gpt2")
                model_to_use = "gpt2"
            
            # Load model
            self.model = AutoModelForCausalLM.from_pretrained(model_to_use)
            
            # Create text generation pipeline
            self.pipeline = pipeline(
                "text-generation",
                model=self.model,
                tokenizer=self.tokenizer,
                max_length=512,
                num_return_sequences=1,
                temperature=0.7,
                do_sample=True,
                device=0 if torch.cuda.is_available() else -1
            )
            
            self.logger.info(f"Successfully loaded model: {model_to_use}")
            
        except Exception as e:
            self.logger.error(f"Failed to load model: {e}")
            # Fallback to pattern-based analysis only
            self.pipeline = None
    
    def analyze_function(self, function_data: Dict) -> Dict:
        """Analyze a function for purpose and vulnerabilities."""
        try:
            disassembly = function_data.get('disassembly', '')
            function_name = function_data.get('name', '')
            
            # Analyze function purpose
            purpose = self._identify_function_purpose(function_name, disassembly)
            
            # Analyze for vulnerabilities
            vulnerabilities = self._detect_vulnerabilities(disassembly, function_name)
            
            # Generate AI analysis if model is available
            ai_analysis = ""
            if self.pipeline:
                ai_analysis = self._generate_ai_analysis(function_name, disassembly)
            
            return {
                'purpose': purpose,
                'vulnerabilities': vulnerabilities,
                'ai_analysis': ai_analysis,
                'confidence': self._calculate_confidence(purpose, vulnerabilities, ai_analysis)
            }
            
        except Exception as e:
            self.logger.error(f"Failed to analyze function: {e}")
            return {
                'purpose': 'Unknown',
                'vulnerabilities': [],
                'ai_analysis': f"Analysis failed: {str(e)}",
                'confidence': 0.0
            }
    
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
        """Generate AI-powered analysis of the function."""
        if not self.pipeline:
            return "AI analysis not available"
        
        try:
            # Truncate disassembly to fit model context
            max_disasm_length = 400  # Reduced to leave more room for generation
            truncated_disasm = disassembly[:max_disasm_length]
            if len(disassembly) > max_disasm_length:
                truncated_disasm += "... [truncated]"
            
            prompt = f"""Analyze this assembly function:
Function: {function_name}
Assembly code:
{truncated_disasm}

Analysis:"""
            
            # Tokenize the prompt to check length
            prompt_tokens = self.tokenizer.encode(prompt, return_tensors="pt")
            prompt_length = prompt_tokens.shape[1]
            
            # Ensure we don't exceed model's max length
            max_model_length = getattr(self.tokenizer, 'model_max_length', 512)
            if max_model_length > 1024:  # Cap at reasonable size
                max_model_length = 512
            
            # Calculate safe generation length
            max_new_tokens = min(150, max_model_length - prompt_length - 10)  # Leave buffer
            
            if max_new_tokens <= 0:
                return "Prompt too long for analysis"
            
            result = self.pipeline(
                prompt, 
                max_new_tokens=max_new_tokens,
                return_full_text=False,  # Only return generated text
                pad_token_id=self.tokenizer.eos_token_id,
                truncation=True
            )
            
            if result and len(result) > 0:
                analysis = result[0]['generated_text'].strip()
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
