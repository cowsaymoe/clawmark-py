import r2pipe
import json
import hashlib
import os
from typing import Dict, List, Optional
import logging


class RadareAnalyzer:
    """Interface for radare2 binary analysis."""
    
    def __init__(self):
        self.r2 = None
        self.logger = logging.getLogger(__name__)
    
    def open_binary(self, file_path: str) -> bool:
        """Open a binary file with radare2."""
        try:
            if self.r2:
                self.r2.quit()
            
            # Open binary with analysis
            self.r2 = r2pipe.open(file_path, flags=['-2'])
            
            # Run basic analysis
            self.r2.cmd('aaa')  # Analyze all
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to open binary {file_path}: {e}")
            return False
    
    def get_binary_info(self, file_path: str) -> Dict:
        """Extract basic binary information."""
        try:
            info = {}
            
            # File information
            file_info = self.r2.cmdj('ij')  # Get file info as JSON
            entry_info = self.r2.cmdj('iej')  # Get entry point info as JSON ([{"vaddr":8384,"paddr":8384,"baddr":0,"laddr":0,"hvaddr":24,"haddr":24,"type":"program"}])
            main_function = self.r2.cmdj('iMj')  # Get main function info as JSON ({"vaddr":8617,"paddr":8617})
            if file_info and 'core' in file_info:
                core_info = file_info['core']
                info.update({
                    'file_name': os.path.basename(file_path),
                    'file_size': core_info.get('size', 0),
                    'format': core_info.get('format', ''),
                    'architecture': f"{file_info.get('bin', {}).get('arch', 0)}",
                    'main_function': {
                        'vaddr': hex(main_function.get('vaddr', 0)),
                        'paddr': hex(main_function.get('paddr', 0)),
                    } if main_function else None,
                    'entry_point': {
                        'vaddr': hex(entry_info[0].get('vaddr', 0)),
                        'paddr': hex(entry_info[0].get('paddr', 0)),
                        'haddr': hex(entry_info[0].get('haddr', 0)),
                        'hvaddr': hex(entry_info[0].get('hvaddr', 0)),
                    } if entry_info else None
                })
            
            # Calculate file hash
            with open(file_path, 'rb') as f:
                info['file_hash'] = hashlib.sha256(f.read()).hexdigest()
            
            return info
            
        except Exception as e:
            self.logger.error(f"Failed to get binary info: {e}")
            return {}
    
    def get_functions_list(self) -> List[Dict]:
        """Get list of all functions in the binary."""
        try:
            functions_data = self.r2.cmdj('aflj')  # Get functions list as JSON
            if not functions_data:
                return []
            
            functions = []
            for func in functions_data:
                function_info = {
                    'name': func.get('name', f"fcn_{func.get('offset', ''):08x}"),
                    'address': hex(func.get('offset', 0)),
                    'size': func.get('size', 0),
                    'type': func.get('type', 'fcn')
                }
                functions.append(function_info)
            
            return functions
            
        except Exception as e:
            self.logger.error(f"Failed to get functions list: {e}")
            return []
    
    def disassemble_function(self, function_address: str) -> str:
        """Disassemble a specific function."""
        try:
            # Seek to function and disassemble
            self.r2.cmd(f's {function_address}')
            disasm = self.r2.cmd('pdg')  # Print disassembly of function
            return disasm
            
        except Exception as e:
            self.logger.error(f"Failed to disassemble function at {function_address}: {e}")
            return ""
    
    def get_function_details(self, function_address: str) -> Dict:
        """Get detailed information about a function."""
        try:
            # Seek to function
            self.r2.cmd(f's {function_address}')
            
            # Get function info
            func_info = self.r2.cmdj('afij')  # Function info as JSON
            if func_info and len(func_info) > 0:
                func = func_info[0]
                
                # Get disassembly
                disasm = self.disassemble_function(function_address)
                
                # Get cross-references
                xrefs_to = self.r2.cmdj('axtj')  # Cross-references to
                xrefs_from = self.r2.cmdj('axfj')  # Cross-references from
                
                # Get strings in function
                strings = self.r2.cmdj('izj')  # All strings (we'll filter later)
                
                return {
                    'name': func.get('name', ''),
                    'address': hex(func.get('offset', 0)),
                    'size': func.get('size', 0),
                    'complexity': func.get('cc', 0),  # Cyclomatic complexity
                    'basic_blocks': func.get('nbbs', 0),
                    'disassembly': disasm,
                    'xrefs_to': xrefs_to or [],
                    'xrefs_from': xrefs_from or [],
                    'calls': func.get('callrefs', []),
                    'local_vars': func.get('vars', [])
                }
            
            return {}
            
        except Exception as e:
            self.logger.error(f"Failed to get function details for {function_address}: {e}")
            return {}
    
    def get_imports(self) -> List[Dict]:
        """Get imported functions."""
        try:
            imports = self.r2.cmdj('iij')  # Get imports as JSON
            return imports or []
        except Exception as e:
            self.logger.error(f"Failed to get imports: {e}")
            return []
    
    def get_strings(self) -> List[Dict]:
        """Get all strings in the binary."""
        try:
            strings = self.r2.cmdj('izj')  # Get strings as JSON
            return strings or []
        except Exception as e:
            self.logger.error(f"Failed to get strings: {e}")
            return []
    
    def close(self):
        """Close the radare2 session."""
        if self.r2:
            self.r2.quit()
            self.r2 = None
