import r2pipe
import hashlib
import os
from typing import Dict, List
import logging
import signal
from contextlib import contextmanager

from clawmark.backends.errors import (
    BackendError,
    ResourceLimit,
    failure_details,
    remote_error,
)


class RadareAnalyzer:
    """Interface for radare2 binary analysis."""

    def __init__(self):
        self.r2 = None
        self.logger = logging.getLogger(__name__)
        self._decompiler_cmd = None  # cached decompiler command for session
        self._function_records = {}
        self._deadline_expired = False
        self._last_failure = None

    def raise_last_failure(self) -> None:
        if self._last_failure is not None:
            raise self._last_failure

    def _remember_failure(self, error: Exception) -> None:
        self._last_failure = remote_error(
            {"error": str(error), "failure": failure_details(error)}
        )

    def identity(self) -> Dict:
        import subprocess
        from pathlib import Path
        from clawmark.reconstruction.store import file_hash, fingerprint

        version = subprocess.run(
            ["r2", "-v"], capture_output=True, text=True, timeout=10, check=True
        )
        plugins = {}
        for setting in ("R2_USER_PLUGINS", "R2_LIBR_PLUGINS"):
            result = subprocess.run(
                ["r2", "-H", setting],
                capture_output=True,
                text=True,
                timeout=10,
                check=True,
            )
            for directory in result.stdout.splitlines():
                for path in sorted(Path(directory).glob("*")):
                    if path.is_file() and path.suffix in (".so", ".dylib", ".dll"):
                        plugins[str(path.resolve())] = file_hash(str(path))
        return {
            "backend": "radare2",
            "version": version.stdout.splitlines()[0],
            "plugins": fingerprint(plugins),
            "user_scripts": False,
            "reconstruction_casts": True,
            "xref_schema": 2,
        }

    def is_alive(self) -> bool:
        return self.r2 is not None and self.r2.process.poll() is None

    @contextmanager
    def deadline(self, seconds: int = 60, *, check_session: bool = True):
        """Bound a synchronous r2 transaction in the owning WSL thread."""

        def expired(signum, frame):
            # r2pipe catches ordinary exceptions inside its read loop. Killing
            # the owned child makes that loop exit instead of swallowing the
            # deadline and waiting forever. No sample process is executed.
            self._deadline_expired = True
            if self.r2 is not None:
                self.r2.process.kill()
            raise ResourceLimit(f"radare2 operation exceeded {seconds}s")

        previous = signal.signal(signal.SIGALRM, expired)
        self._deadline_expired = False
        signal.setitimer(signal.ITIMER_REAL, seconds)
        try:
            yield
            if self._deadline_expired:
                raise ResourceLimit(f"radare2 operation exceeded {seconds}s")
            if (
                check_session
                and self.r2 is not None
                and self.r2.process.poll() is not None
            ):
                raise BackendError("radare2 session exited")
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)

    @staticmethod
    def _integer(value, default=None):
        """Normalize an integer-like radare2 field without inventing a value."""
        if isinstance(value, bool):
            return default
        if isinstance(value, int):
            return value
        if isinstance(value, str):
            try:
                return int(value, 0)
            except ValueError:
                return default
        return default

    def _dict_list(self, value, label: str) -> List[Dict]:
        """Normalize a JSON result that is specified to be a list of objects."""
        if value is None:
            return []
        if not isinstance(value, list):
            self.logger.warning(
                "Ignoring malformed %s output: expected a list, got %s",
                label,
                type(value).__name__,
            )
            return []

        normalized = [item for item in value if isinstance(item, dict)]
        if len(normalized) != len(value):
            self.logger.warning(
                "Ignored %d malformed item(s) in %s output",
                len(value) - len(normalized),
                label,
            )
        return normalized

    @classmethod
    def _address(cls, value) -> str:
        """Return a safe radare2 seek expression for an integer address."""
        address = cls._integer(value)
        if address is None or address < 0:
            raise ValueError(f"Invalid address: {value!r}")
        return hex(address)

    def open_binary(self, file_path: str, deep: bool = False) -> bool:
        """Open a binary file with radare2.

        Args:
            file_path: Path to the binary.
            deep: When True, run extended analysis (aaaa) plus type
                  recovery passes. Slower but produces better type
                  information for reconstruction.
        """
        self._last_failure = None
        try:
            if self.r2:
                self.r2.quit()

            # A cached command belongs to the previous radare2 session. The
            # newly opened binary must probe its available decompiler again.
            self._decompiler_cmd = None
            self._function_records = {}

            # Open binary with analysis
            self.r2 = r2pipe.open(file_path, flags=["-2", "-N"])

            if deep:
                self.r2.cmd("aaaa")  # Full analysis with experimental passes
                self.r2.cmd("afta")  # Type matching for function arguments
                self.r2.cmd("aaft")  # Recover function types from callees
            else:
                self.r2.cmd("aaa")  # Standard analysis
            return True

        except Exception as e:
            self._remember_failure(e)
            self.logger.error(f"Failed to open binary {file_path}: {e}")
            if self.r2:
                try:
                    self.close()
                except Exception:
                    pass
                self.r2 = None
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

            if not isinstance(file_info, dict) or not isinstance(
                file_info.get("core"), dict
            ):
                self.logger.error("radare2 returned malformed binary metadata")
                return {}

            core_info = file_info["core"]
            bin_info = file_info.get("bin")
            if not isinstance(bin_info, dict):
                bin_info = {}
            entry_records = self._dict_list(entry_info, "entry-point")
            main_record = main_function if isinstance(main_function, dict) else {}
            entry_address = (
                self._integer(entry_records[0].get("vaddr")) if entry_records else None
            )
            main_address = self._integer(main_record.get("vaddr"))
            info.update(
                {
                    "file_name": os.path.basename(file_path),
                    "file_size": self._integer(core_info.get("size"), 0),
                    "format": str(core_info.get("format") or ""),
                    "architecture": str(bin_info.get("arch") or ""),
                    "bits": self._integer(bin_info.get("bits")),
                    "endianness": bin_info.get("endian"),
                    "os": bin_info.get("os"),
                    "image_base": (
                        hex(self._integer(bin_info.get("baddr")))
                        if self._integer(bin_info.get("baddr")) is not None
                        else None
                    ),
                    "main_function": (
                        str(main_address) if main_address is not None else None
                    ),
                    "entry_point": (
                        str(entry_address) if entry_address is not None else None
                    ),
                }
            )

            # Calculate file hash
            with open(file_path, "rb") as f:
                digest = hashlib.sha256()
                for chunk in iter(lambda: f.read(1024 * 1024), b""):
                    digest.update(chunk)
                info["file_hash"] = digest.hexdigest()

            return info

        except Exception as e:
            self.logger.error(f"Failed to get binary info: {e}")
            return {}

    def get_functions_list(self) -> List[Dict]:
        """Get list of all functions in the binary."""
        try:
            functions_data = self._dict_list(
                self.r2.cmdj("aflj"), "function-list"
            )  # Get functions list as JSON
            if not functions_data:
                return []

            functions = []
            used_names = set()
            for func in functions_data:
                offset = self._integer(func.get("offset"))
                if offset is None or offset < 0:
                    self.logger.warning(
                        "Ignoring function with invalid offset: %r", func.get("offset")
                    )
                    continue
                raw_name = func.get("name")
                self._function_records[hex(offset)] = func
                if not isinstance(raw_name, str) or not raw_name:
                    raw_name = f"fcn.{offset:08x}"
                name = raw_name
                if name in used_names:
                    name = f"{raw_name}__at_{offset:08x}"
                    counter = 2
                    while name in used_names:
                        name = f"{raw_name}__at_{offset:08x}_{counter}"
                        counter += 1
                    self.logger.warning(
                        "Disambiguated duplicate function name %r as %r",
                        raw_name,
                        name,
                    )
                used_names.add(name)
                function_info = {
                    "name": name,
                    "original_name": raw_name,
                    "address": hex(offset),
                    "offset": offset,
                    "size": max(0, self._integer(func.get("size"), 0)),
                    "type": str(func.get("type") or "fcn"),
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
            self.r2.cmd(f"s {self._address(function_address)}")
            disasm = self.r2.cmd("pdc")  # Print disassembly of function
            return disasm if isinstance(disasm, str) else ""

        except Exception as e:
            self.logger.error(
                f"Failed to disassemble function at {function_address}: {e}"
            )
            return ""

    def get_function_details(self, function_address: str) -> Dict:
        """Get detailed information about a function."""
        try:
            # Seek to function
            safe_address = self._address(function_address)
            self.r2.cmd(f"s {safe_address}")

            # Get function info
            func_info = self._dict_list(
                self.r2.cmdj("afij"), "function-details"
            )  # Function info as JSON
            if func_info:
                func = func_info[0]

                # Get disassembly
                disasm = self.disassemble_function(function_address)

                # Get cross-references
                xrefs_to = self._dict_list(
                    self.r2.cmdj("axtj"), "incoming-xrefs"
                )  # Cross-references to
                xrefs_from = self._dict_list(
                    self.r2.cmdj("axfj"), "outgoing-xrefs"
                )  # Cross-references from

                return {
                    "name": func.get("name", ""),
                    "address": safe_address,
                    "size": max(0, self._integer(func.get("size"), 0)),
                    "complexity": max(
                        0, self._integer(func.get("cc"), 0)
                    ),  # Cyclomatic complexity
                    "basic_blocks": max(0, self._integer(func.get("nbbs"), 0)),
                    "disassembly": disasm,
                    "xrefs_to": xrefs_to,
                    "xrefs_from": xrefs_from,
                    "calls": self._dict_list(func.get("callrefs"), "callrefs"),
                    "local_vars": self._dict_list(func.get("vars"), "variables"),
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
        self._last_failure = None
        try:
            self.r2.cmd(f"s {self._address(function_address)}")

            def decompiler_text(command: str) -> str:
                if command == "pdg":
                    self.r2.cmd("e r2ghidra.casts=true")
                result = self.r2.cmd(command)
                if isinstance(result, str):
                    return result
                self.logger.warning(
                    "Ignoring malformed %s decompiler output: expected text, got %s",
                    command,
                    type(result).__name__,
                )
                return ""

            if decompiler != "auto":
                # Record it so active_decompiler reports what was really used.
                self._decompiler_cmd = decompiler
                return decompiler_text(decompiler)

            # Use cached decompiler if we already found one that works
            if self._decompiler_cmd:
                return decompiler_text(self._decompiler_cmd)

            # Try decompilers in preference order
            for cmd in ["pdg", "pdd", "pdc"]:
                try:
                    result = decompiler_text(cmd)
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
            return decompiler_text("pdc")

        except Exception as e:
            self._remember_failure(e)
            self.logger.error(
                f"Failed to decompile function at {function_address}: {e}"
            )
            return ""

    def get_call_graph(self, functions: List[Dict]) -> Dict[str, List[str]]:
        """Build a call graph adjacency list from function callrefs.

        Returns dict mapping function name -> list of called function names.
        """
        call_graph = {}
        address_to_name = {}
        for func in functions:
            if not isinstance(func, dict):
                continue
            offset = self._integer(func.get("offset"))
            name = func.get("name")
            if offset is not None and isinstance(name, str) and name:
                address_to_name[offset] = name
        for func in functions:
            if not isinstance(func, dict):
                continue
            name = func.get("name", "")
            call_graph[name] = []
            try:
                address = self._address(func.get("address"))
                cached = self._function_records.get(address)
                if cached is not None and "callrefs" in cached:
                    func_info = [cached]
                else:
                    refs = self.r2.cmdj(f"axffj @ {address}")
                    if refs is None or not isinstance(refs, list):
                        raise RuntimeError(
                            f"Cross-references unavailable for {address}"
                        )
                    func_info = [{"callrefs": refs}]
                if not func_info:
                    continue
                calls = []
                for ref in self._dict_list(func_info[0].get("callrefs"), "callrefs"):
                    if ref.get("type") not in (None, "CALL", "CODE", "JMP"):
                        continue
                    target = self._integer(ref.get("ref", ref.get("addr")))
                    called_name = address_to_name.get(target)
                    if called_name and called_name not in calls:
                        calls.append(called_name)
                call_graph[name] = calls
            except Exception as e:
                raise RuntimeError(f"Failed to read calls for {name}: {e}") from e
        return call_graph

    def get_imports(self) -> List[Dict]:
        """Get imported functions."""
        try:
            imports = self._dict_list(self.r2.cmdj("iij"), "imports")
            normalized = []
            for item in imports:
                name = item.get("name")
                if not isinstance(name, str) or not name:
                    continue
                record = dict(item)
                record["name"] = name
                normalized.append(record)
            return normalized
        except Exception as e:
            self.logger.error(f"Failed to get imports: {e}")
            return []

    def get_strings(self) -> List[Dict]:
        """Get all strings in the binary."""
        try:
            strings = self._dict_list(self.r2.cmdj("izj"), "strings")
            normalized = []
            for item in strings:
                value = item.get("string")
                address = self._integer(item.get("vaddr", item.get("paddr")))
                if not isinstance(value, str) or address is None or address < 0:
                    continue
                record = dict(item)
                record["string"] = value
                record["vaddr"] = address
                record["length"] = max(0, self._integer(item.get("length"), len(value)))
                record["section"] = str(item.get("section") or "")
                normalized.append(record)
            return normalized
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

            flags = self._dict_list(self.r2.cmdj("fj"), "flags")
            flag_map: Dict[str, str] = {}
            for flag in flags:
                name = flag.get("name", "")
                if not isinstance(name, str) or not name.startswith("str."):
                    continue
                offset = self._integer(flag.get("offset"))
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
            symbols = self._dict_list(self.r2.cmdj("isj"), "symbols")
            if not symbols:
                return []
            # Filter to data-type symbols (exclude functions/imports)
            data_syms = []
            for sym in symbols:
                sym_type = str(sym.get("type") or "").lower()
                if sym_type in ("obj", "object"):
                    address = self._integer(sym.get("vaddr", sym.get("paddr")))
                    size = self._integer(sym.get("size"))
                    name = sym.get("name")
                    if (
                        address is None
                        or address < 0
                        or size is None
                        or size < 0
                        or not isinstance(name, str)
                    ):
                        continue
                    record = dict(sym)
                    record["name"] = name
                    record["vaddr"] = address
                    record["size"] = size
                    data_syms.append(record)
            return data_syms
        except Exception as e:
            self.logger.error(f"Failed to get data symbols: {e}")
            return []

    def get_sections(self) -> List[Dict]:
        """Get binary sections metadata."""
        try:
            sections = self._dict_list(self.r2.cmdj("iSj"), "sections")
            normalized = []
            for item in sections:
                address = self._integer(item.get("vaddr", item.get("paddr")))
                size = self._integer(item.get("vsize", item.get("size")))
                if address is None or size is None or address < 0 or size < 0:
                    continue
                record = dict(item)
                record["name"] = str(item.get("name") or "")
                record["vaddr"] = address
                record["vsize"] = size
                normalized.append(record)
            return normalized
        except Exception as e:
            self.logger.error(f"Failed to get sections: {e}")
            return []

    def read_string_at(self, address: int) -> str:
        """Read a NUL-terminated string at an address. Empty string if there is none."""
        try:
            self.r2.cmd(f"s {self._address(address)}")
            value = self.r2.cmd("psz")
            return value.rstrip("\n") if isinstance(value, str) else ""
        except Exception as e:
            self.logger.error(f"Failed to read string at {address}: {e}")
            return ""

    def read_bytes_at(self, address: str, size: int) -> str:
        """Read hex bytes at a given address. Returns hex string."""
        try:
            safe_size = self._integer(size)
            if safe_size is None or not 0 <= safe_size <= 65536:
                raise ValueError(f"Invalid byte count: {size!r}")
            self.r2.cmd(f"s {self._address(address)}")
            result = self.r2.cmd(f"p8 {safe_size}")
            if not isinstance(result, str):
                return ""
            compact = "".join(result.split())
            if len(compact) % 2 or any(
                ch not in "0123456789abcdefABCDEF" for ch in compact
            ):
                self.logger.warning("radare2 returned malformed hex bytes")
                return ""
            expected_length = safe_size * 2
            if len(compact) != expected_length:
                self.logger.warning(
                    "radare2 returned %d byte(s), expected %d",
                    len(compact) // 2,
                    safe_size,
                )
                return ""
            return compact
        except Exception as e:
            self.logger.error(f"Failed to read bytes at {address}: {e}")
            return ""

    def get_flags_in_range(self, address: int, size: int) -> List[Dict]:
        """Get flags/labels within an address range (useful for table entries)."""
        try:
            start = self._integer(address)
            length = self._integer(size)
            if start is None or length is None or length < 0:
                return []
            flags = self._dict_list(
                self.r2.cmdj(f"fj @ {self._address(start)}"), "flags-in-range"
            )
            return [
                flag
                for flag in flags
                if (offset := self._integer(flag.get("offset"))) is not None
                and start <= offset < start + length
            ]
        except Exception as e:
            self.logger.error(f"Failed to get flags: {e}")
            return []

    def get_exports(self) -> List[Dict]:
        """Get exported symbols (the public API for shared libraries)."""
        try:
            exports = self._dict_list(self.r2.cmdj("iEj"), "exports")
            normalized = []
            for item in exports:
                name = item.get("name")
                if not isinstance(name, str) or not name:
                    continue
                record = dict(item)
                record["name"] = name
                normalized.append(record)
            return normalized
        except Exception as e:
            self.logger.error(f"Failed to get exports: {e}")
            return []

    def get_function_signature(self, function_address: str) -> str:
        """Get the type signature radare2 inferred for a function.

        Returns a C-style signature string like ``int main(int argc, char **argv)``
        or an empty string when unavailable.
        """
        try:
            self.r2.cmd(f"s {self._address(function_address)}")
            raw = self.r2.cmd("afs")
            sig = raw.strip() if isinstance(raw, str) else ""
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
            if not isinstance(raw, str):
                return []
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
            return self._dict_list(self.r2.cmdj("irj"), "relocations")
        except Exception as e:
            self.logger.error(f"Failed to get relocations: {e}")
            return []

    def close(self):
        """Close the radare2 session."""
        if self.r2:
            try:
                with self.deadline(5, check_session=False):
                    self.r2.quit()
            finally:
                self.r2 = None
        self._decompiler_cmd = None
