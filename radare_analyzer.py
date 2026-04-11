import r2pipe
import hashlib
import os
from typing import Dict, List
import logging


class RadareAnalyzer:
    """Interface for radare2 binary analysis."""

    def __init__(self):
        self.r2 = None
        self.logger = logging.getLogger(__name__)
        self._decompiler_cmd = None  # cached decompiler command for session

    def open_binary(self, file_path: str) -> bool:
        """Open a binary file with radare2."""
        try:
            if self.r2:
                self.r2.quit()

            # Open binary with analysis
            self.r2 = r2pipe.open(file_path, flags=["-2"])

            # Run basic analysis
            self.r2.cmd("aaa")  # Analyze all
            return True

        except Exception as e:
            self.logger.error(f"Failed to open binary {file_path}: {e}")
            return False

    def get_binary_info(self, file_path: str) -> Dict:
        """Extract basic binary information."""
        try:
            info = {}

            # File information
            file_info = self.r2.cmdj("ij")  # Get file info as JSON
            entry_info = self.r2.cmdj(
                "iej"
            )  # Get entry point info as JSON ([{"vaddr":8384,"paddr":8384,"baddr":0,"laddr":0,"hvaddr":24,"haddr":24,"type":"program"}])
            main_function = self.r2.cmdj(
                "iMj"
            )  # Get main function info as JSON ({"vaddr":8617,"paddr":8617})

            if file_info and "core" in file_info:
                core_info = file_info["core"]
                info.update(
                    {
                        "file_name": os.path.basename(file_path),
                        "file_size": core_info.get("size", 0),
                        "format": core_info.get("format", ""),
                        "architecture": f"{file_info.get('bin', {}).get('arch', 0)}",
                        "main_function": str(main_function.get("vaddr"))
                        if main_function
                        else None,
                        "entry_point": str(entry_info[0].get("vaddr"))
                        if entry_info
                        else None,
                    }
                )

            # Calculate file hash
            with open(file_path, "rb") as f:
                info["file_hash"] = hashlib.sha256(f.read()).hexdigest()

            return info

        except Exception as e:
            self.logger.error(f"Failed to get binary info: {e}")
            return {}

    def get_functions_list(self) -> List[Dict]:
        """Get list of all functions in the binary."""
        try:
            functions_data = self.r2.cmdj("aflj")  # Get functions list as JSON
            if not functions_data:
                return []

            functions = []
            for func in functions_data:
                function_info = {
                    "name": func.get("name", f"fcn_{func.get('offset', ''):08x}"),
                    "address": hex(func.get("offset", 0)),
                    "offset": func.get("offset", 0),
                    "size": func.get("size", 0),
                    "type": func.get("type", "fcn"),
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
            self.r2.cmd(f"s {function_address}")
            disasm = self.r2.cmd("pdc")  # Print disassembly of function
            return disasm

        except Exception as e:
            self.logger.error(
                f"Failed to disassemble function at {function_address}: {e}"
            )
            return ""

    def get_function_details(self, function_address: str) -> Dict:
        """Get detailed information about a function."""
        try:
            # Seek to function
            self.r2.cmd(f"s {function_address}")

            # Get function info
            func_info = self.r2.cmdj("afij")  # Function info as JSON
            if func_info and len(func_info) > 0:
                func = func_info[0]

                # Get disassembly
                disasm = self.disassemble_function(function_address)

                # Get cross-references
                xrefs_to = self.r2.cmdj("axtj")  # Cross-references to
                xrefs_from = self.r2.cmdj("axfj")  # Cross-references from

                return {
                    "name": func.get("name", ""),
                    "address": hex(func.get("offset", 0)),
                    "size": func.get("size", 0),
                    "complexity": func.get("cc", 0),  # Cyclomatic complexity
                    "basic_blocks": func.get("nbbs", 0),
                    "disassembly": disasm,
                    "xrefs_to": xrefs_to or [],
                    "xrefs_from": xrefs_from or [],
                    "calls": func.get("callrefs", []),
                    "local_vars": func.get("vars", []),
                }

            return {}

        except Exception as e:
            self.logger.error(
                f"Failed to get function details for {function_address}: {e}"
            )
            return {}

    def decompile_function(
        self, function_address: str, decompiler: str = "auto"
    ) -> str:
        """Decompile a function into C-like pseudocode.

        Args:
            function_address: Hex address of the function.
            decompiler: Which decompiler to use. 'auto' tries pdg -> pdd -> pdc.
                        Can also be 'pdc', 'pdd', or 'pdg' to force a specific one.
        """
        try:
            self.r2.cmd(f"s {function_address}")

            if decompiler != "auto":
                return self.r2.cmd(decompiler) or ""

            # Use cached decompiler if we already found one that works
            if self._decompiler_cmd:
                return self.r2.cmd(self._decompiler_cmd) or ""

            # Try decompilers in preference order
            for cmd in ["pdg", "pdd", "pdc"]:
                try:
                    result = self.r2.cmd(cmd)
                    if (
                        result
                        and not result.startswith("Invalid")
                        and len(result.strip()) > 10
                    ):
                        self._decompiler_cmd = cmd
                        self.logger.info(f"Using decompiler: {cmd}")
                        return result
                except Exception:
                    continue

            # Final fallback - pdc is always available
            self._decompiler_cmd = "pdc"
            return self.r2.cmd("pdc") or ""

        except Exception as e:
            self.logger.error(
                f"Failed to decompile function at {function_address}: {e}"
            )
            return ""

    def get_call_graph(self, functions: List[Dict]) -> Dict[str, List[str]]:
        """Build a call graph adjacency list from function callrefs.

        Returns dict mapping function name -> list of called function names.
        """
        call_graph = {}
        try:
            for func in functions:
                address = func.get("address", "")
                name = func.get("name", "")
                self.r2.cmd(f"s {address}")
                func_info = self.r2.cmdj("afij")
                calls = []
                if func_info and len(func_info) > 0:
                    for ref in func_info[0].get("callrefs", []):
                        ref_addr = hex(ref.get("addr", 0))
                        # Find the function name for this address
                        for f in functions:
                            if f.get("address") == ref_addr:
                                calls.append(f["name"])
                                break
                call_graph[name] = calls
        except Exception as e:
            self.logger.error(f"Failed to build call graph: {e}")
        return call_graph

    def get_imports(self) -> List[Dict]:
        """Get imported functions."""
        try:
            imports = self.r2.cmdj("iij")  # Get imports as JSON
            return imports or []
        except Exception as e:
            self.logger.error(f"Failed to get imports: {e}")
            return []

    def get_strings(self) -> List[Dict]:
        """Get all strings in the binary."""
        try:
            strings = self.r2.cmdj("izj")  # Get strings as JSON
            return strings or []
        except Exception as e:
            self.logger.error(f"Failed to get strings: {e}")
            return []

    def close(self):
        """Close the radare2 session."""
        if self.r2:
            self.r2.quit()
            self.r2 = None
