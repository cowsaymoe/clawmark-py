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

    def open_binary(self, file_path: str, deep: bool = False) -> bool:
        """Open a binary file with radare2.

        Args:
            file_path: Path to the binary.
            deep: When True, run extended analysis (aaaa) plus type
                  recovery passes. Slower but produces better type
                  information for reconstruction.
        """
        try:
            if self.r2:
                self.r2.quit()

            # Open binary with analysis
            self.r2 = r2pipe.open(file_path, flags=["-2"])

            if deep:
                self.r2.cmd("aaaa")  # Full analysis with experimental passes
                self.r2.cmd("afta")  # Type matching for function arguments
                self.r2.cmd("aaft")  # Recover function types from callees
            else:
                self.r2.cmd("aaa")  # Standard analysis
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

    @property
    def active_decompiler(self) -> str:
        """The decompiler command in use, or 'none' before one has been chosen."""
        return self._decompiler_cmd or "none"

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
                # Record it so active_decompiler reports what was really used.
                self._decompiler_cmd = decompiler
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

    def get_string_flag_map(self) -> Dict[str, str]:
        """Map radare2 string flag names to the string contents they point at.

        The decompiler refers to string data by flag name (``str.Hello_world``),
        but that name is a lossy encoding: spaces and punctuation collapse to
        underscores and apostrophes vanish entirely, so it cannot be decoded
        back into the original text.  Joining the flag table to the string table
        on address recovers the real content.

        Returns a dict like ``{"str.Hello_world": "Hello, world!"}``.
        """
        try:
            by_addr = {}
            for s in self.get_strings():
                addr = s.get("vaddr", s.get("paddr"))
                value = s.get("string")
                if addr is not None and value is not None:
                    by_addr[addr] = value

            if not by_addr:
                return {}

            flags = self.r2.cmdj("fj") or []
            flag_map: Dict[str, str] = {}
            for flag in flags:
                name = flag.get("name", "")
                if not name.startswith("str."):
                    continue
                offset = flag.get("offset")
                value = by_addr.get(offset)
                if value is None and offset is not None:
                    # Analysis can create str. flags for addresses the binary's
                    # string table does not list.  Read those straight from the
                    # file so the map stays complete — callers must never have
                    # to invent contents for a reference they cannot resolve.
                    value = self.read_string_at(offset)
                if value:
                    flag_map[name] = value
            return flag_map
        except Exception as e:
            self.logger.error(f"Failed to build string flag map: {e}")
            return {}

    def get_data_symbols(self) -> List[Dict]:
        """Get global data symbols (objects, tables, etc.)."""
        try:
            symbols = self.r2.cmdj("isj")  # Get symbols as JSON
            if not symbols:
                return []
            # Filter to data-type symbols (exclude functions/imports)
            data_syms = []
            for sym in symbols:
                sym_type = sym.get("type", "").lower()
                if sym_type in ("obj", "object"):
                    data_syms.append(sym)
            return data_syms
        except Exception as e:
            self.logger.error(f"Failed to get data symbols: {e}")
            return []

    def get_sections(self) -> List[Dict]:
        """Get binary sections metadata."""
        try:
            sections = self.r2.cmdj("iSj")  # Get sections as JSON
            return sections or []
        except Exception as e:
            self.logger.error(f"Failed to get sections: {e}")
            return []

    def read_string_at(self, address: int) -> str:
        """Read a NUL-terminated string at an address. Empty string if there is none."""
        try:
            self.r2.cmd(f"s {address}")
            return (self.r2.cmd("psz") or "").rstrip("\n")
        except Exception as e:
            self.logger.error(f"Failed to read string at {address}: {e}")
            return ""

    def read_bytes_at(self, address: str, size: int) -> str:
        """Read hex bytes at a given address. Returns hex string."""
        try:
            self.r2.cmd(f"s {address}")
            return self.r2.cmd(f"p8 {size}") or ""
        except Exception as e:
            self.logger.error(f"Failed to read bytes at {address}: {e}")
            return ""

    def get_flags_in_range(self, address: int, size: int) -> List[Dict]:
        """Get flags/labels within an address range (useful for table entries)."""
        try:
            flags = self.r2.cmdj(f"fj @ {address}") or []
            return [f for f in flags if address <= f.get("offset", 0) < address + size]
        except Exception as e:
            self.logger.error(f"Failed to get flags: {e}")
            return []

    def get_exports(self) -> List[Dict]:
        """Get exported symbols (the public API for shared libraries)."""
        try:
            exports = self.r2.cmdj("iEj")
            return exports or []
        except Exception as e:
            self.logger.error(f"Failed to get exports: {e}")
            return []

    def get_function_signature(self, function_address: str) -> str:
        """Get the type signature radare2 inferred for a function.

        Returns a C-style signature string like ``int main(int argc, char **argv)``
        or an empty string when unavailable.
        """
        try:
            self.r2.cmd(f"s {function_address}")
            sig = self.r2.cmd("afs").strip()
            # radare2 returns the raw name; discard if it looks bogus
            if sig and "(" in sig and not sig.startswith("?"):
                return sig
            return ""
        except Exception as e:
            self.logger.error(f"Failed to get signature at {function_address}: {e}")
            return ""

    # Radare2 built-in ELF / format types that are not part of the actual
    # binary's source code.  These would bloat the output with hundreds of
    # irrelevant lines, so we skip them.
    _BUILTIN_TYPE_PREFIXES = (
        "elf_",
        "Elf32_",
        "Elf64_",
        "pe_",
        "PE_",
        "mach0_",
        "macho_",
        "coff_",
        "dex_",
        "elf ",
        "Elf32 ",
        "Elf64 ",
    )

    def get_detected_types(self) -> List[str]:
        """Return type definitions (structs, enums, typedefs) that radare2 knows.

        Each entry is a C type-definition string (e.g. ``struct foo { int x; };``).
        Radare2 built-in format types (ELF, PE, …) are filtered out.
        """
        try:
            # 'tc' prints all types in C syntax
            raw = self.r2.cmd("tc") or ""
            # Split into individual definitions (each starts at column 0)
            defs: List[str] = []
            current: List[str] = []
            for line in raw.splitlines():
                if line and not line[0].isspace() and current:
                    defs.append("\n".join(current))
                    current = [line]
                else:
                    current.append(line)
            if current:
                defs.append("\n".join(current))

            results = []
            for d in defs:
                d = d.strip()
                if len(d) <= 5:
                    continue

                # Skip radare2 built-in format types
                # The first line looks like "enum elf_class {" or "struct Elf32_Ehdr {"
                first_line = d.split("\n", 1)[0]
                # Extract the type name (second token after enum/struct/typedef/union)
                tokens = first_line.split()
                type_name = tokens[1] if len(tokens) >= 2 else ""
                if any(type_name.startswith(p) for p in self._BUILTIN_TYPE_PREFIXES):
                    continue

                # Fix missing closing brace: radare2's tc sometimes emits
                # "enum foo {\n  ...\n;" instead of "enum foo {\n  ...\n};"
                if "{" in d and "}" not in d and d.rstrip().endswith(";"):
                    d = d.rstrip().rstrip(";") + "\n};"

                results.append(d)
            return results
        except Exception as e:
            self.logger.error(f"Failed to get detected types: {e}")
            return []

    def get_relocations(self) -> List[Dict]:
        """Get relocation entries (dynamic linking fixups)."""
        try:
            relocs = self.r2.cmdj("irj")
            return relocs or []
        except Exception as e:
            self.logger.error(f"Failed to get relocations: {e}")
            return []

    def close(self):
        """Close the radare2 session."""
        if self.r2:
            self.r2.quit()
            self.r2 = None
