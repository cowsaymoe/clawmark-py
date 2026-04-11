import os
import re
import shutil
import logging
from typing import Dict, List, Set
from tqdm import tqdm
from colorama import Fore, Style

from radare_analyzer import RadareAnalyzer
from ai_analyzer import AIAnalyzer


# C reserved keywords -- never allow these as renamed identifiers
C_KEYWORDS = {
    "auto",
    "break",
    "case",
    "char",
    "const",
    "continue",
    "default",
    "do",
    "double",
    "else",
    "enum",
    "extern",
    "float",
    "for",
    "goto",
    "if",
    "inline",
    "int",
    "long",
    "register",
    "restrict",
    "return",
    "short",
    "signed",
    "sizeof",
    "static",
    "struct",
    "switch",
    "typedef",
    "union",
    "unsigned",
    "void",
    "volatile",
    "while",
    "_Bool",
    "_Complex",
    "_Imaginary",
}

# Map imported function names to their standard C headers
IMPORT_TO_HEADER = {
    "printf": "stdio.h",
    "fprintf": "stdio.h",
    "sprintf": "stdio.h",
    "snprintf": "stdio.h",
    "puts": "stdio.h",
    "fputs": "stdio.h",
    "putchar": "stdio.h",
    "getchar": "stdio.h",
    "gets": "stdio.h",
    "fgets": "stdio.h",
    "fopen": "stdio.h",
    "fclose": "stdio.h",
    "fread": "stdio.h",
    "fwrite": "stdio.h",
    "fseek": "stdio.h",
    "ftell": "stdio.h",
    "rewind": "stdio.h",
    "scanf": "stdio.h",
    "fscanf": "stdio.h",
    "sscanf": "stdio.h",
    "perror": "stdio.h",
    "malloc": "stdlib.h",
    "calloc": "stdlib.h",
    "realloc": "stdlib.h",
    "free": "stdlib.h",
    "exit": "stdlib.h",
    "abort": "stdlib.h",
    "atoi": "stdlib.h",
    "atol": "stdlib.h",
    "atof": "stdlib.h",
    "strtol": "stdlib.h",
    "strtoul": "stdlib.h",
    "system": "stdlib.h",
    "getenv": "stdlib.h",
    "abs": "stdlib.h",
    "rand": "stdlib.h",
    "srand": "stdlib.h",
    "qsort": "stdlib.h",
    "bsearch": "stdlib.h",
    "strcpy": "string.h",
    "strncpy": "string.h",
    "strcat": "string.h",
    "strncat": "string.h",
    "strcmp": "string.h",
    "strncmp": "string.h",
    "strlen": "string.h",
    "strchr": "string.h",
    "strrchr": "string.h",
    "strstr": "string.h",
    "memcpy": "string.h",
    "memmove": "string.h",
    "memset": "string.h",
    "memcmp": "string.h",
    "strtok": "string.h",
    "strdup": "string.h",
    "open": "fcntl.h",
    "close": "unistd.h",
    "read": "unistd.h",
    "write": "unistd.h",
    "lseek": "unistd.h",
    "fork": "unistd.h",
    "execve": "unistd.h",
    "pipe": "unistd.h",
    "dup": "unistd.h",
    "dup2": "unistd.h",
    "sleep": "unistd.h",
    "getpid": "unistd.h",
    "socket": "sys/socket.h",
    "connect": "sys/socket.h",
    "bind": "sys/socket.h",
    "listen": "sys/socket.h",
    "accept": "sys/socket.h",
    "send": "sys/socket.h",
    "recv": "sys/socket.h",
    "setsockopt": "sys/socket.h",
    "pthread_create": "pthread.h",
    "pthread_join": "pthread.h",
    "pthread_mutex_lock": "pthread.h",
    "pthread_mutex_unlock": "pthread.h",
    "mmap": "sys/mman.h",
    "munmap": "sys/mman.h",
    "signal": "signal.h",
    "raise": "signal.h",
    "time": "time.h",
    "clock": "time.h",
    "difftime": "time.h",
    "localtime": "time.h",
    "strftime": "time.h",
}


class RenameMap:
    """Tracks and applies function and variable renames across all decompiled code."""

    def __init__(self):
        self.function_renames: Dict[str, str] = {}
        self.variable_renames: Dict[str, Dict[str, str]] = {}
        self._known_imports: Set[str] = set()

    def set_imports(self, import_names: List[str]):
        """Register imported function names that should never be renamed."""
        for name in import_names:
            # Strip sym.imp. prefix to get bare name
            bare = self._strip_import_prefix(name)
            self._known_imports.add(bare)
            self._known_imports.add(name)

    @staticmethod
    def _strip_import_prefix(name: str) -> str:
        """Remove radare2 import prefixes like sym.imp. from a name."""
        for prefix in ("sym.imp.", "sym.", "reloc.", "imp."):
            if name.startswith(prefix):
                return name[len(prefix) :]
        return name

    # Runtime/linker functions that should never be renamed
    _SKIP_FUNCTIONS = {
        "main",
        "_start",
        "__libc_start_main",
        "__libc_csu_init",
        "__libc_csu_fini",
        "_init",
        "_fini",
        "__do_global_dtors_aux",
        "register_tm_clones",
        "deregister_tm_clones",
        "frame_dummy",
        "__stack_chk_fail",
        "__gmon_start__",
        "__cxa_finalize",
        "_dl_relocate_static_pie",
        "__do_global_ctors_aux",
    }

    def should_rename_function(self, name: str) -> bool:
        """Check whether a function name should be sent for AI renaming.

        Uses a denylist approach: rename everything except known imports,
        runtime/linker functions, and names that start with underscores
        (typically compiler-generated).
        """
        bare = self._strip_import_prefix(name)
        # Don't rename imports
        if bare in self._known_imports:
            return False
        # Don't rename known runtime/linker functions
        if bare in self._SKIP_FUNCTIONS:
            return False
        # Don't rename compiler-internal names (double underscore prefix)
        if bare.startswith("__"):
            return False
        return True

    def add_function_rename(self, old_name: str, new_name: str):
        self.function_renames[old_name] = new_name

    def add_variable_renames(self, function_name: str, renames: Dict[str, str]):
        self.variable_renames[function_name] = renames

    def resolve_conflicts(self):
        """Deduplicate renamed function names and reject C keywords."""
        seen: Dict[str, str] = {}  # new_name -> first old_name that claimed it
        resolved = {}

        for old_name, new_name in self.function_renames.items():
            # Sanitize: only allow valid C identifiers
            sanitized = re.sub(r"[^a-zA-Z0-9_]", "_", new_name)
            if not sanitized or sanitized[0].isdigit():
                sanitized = "func_" + sanitized

            # Reject C keywords
            if sanitized in C_KEYWORDS:
                sanitized = sanitized + "_func"

            # Deduplicate
            if sanitized in seen:
                counter = 2
                while f"{sanitized}_{counter}" in seen:
                    counter += 1
                sanitized = f"{sanitized}_{counter}"

            seen[sanitized] = old_name
            resolved[old_name] = sanitized

        self.function_renames = resolved

    def apply_function_renames(self, code: str) -> str:
        """Apply all function renames to a code string using word-boundary matching."""
        if not self.function_renames:
            return code

        # Sort by length descending to prevent substring collisions
        sorted_renames = sorted(
            self.function_renames.items(), key=lambda x: len(x[0]), reverse=True
        )
        for old_name, new_name in sorted_renames:
            # Use word boundaries; escape the old name for regex safety
            pattern = r"\b" + re.escape(old_name) + r"\b"
            code = re.sub(pattern, new_name, code)
        return code

    def apply_variable_renames(self, code: str, function_name: str) -> str:
        """Apply variable renames for a specific function."""
        var_map = self.variable_renames.get(function_name, {})
        if not var_map:
            return code

        sorted_renames = sorted(var_map.items(), key=lambda x: len(x[0]), reverse=True)
        for old_var, new_var in sorted_renames:
            pattern = r"\b" + re.escape(old_var) + r"\b"
            code = re.sub(pattern, new_var, code)
        return code


def clean_decompiler_output(code: str) -> str:
    """Clean up radare2 decompiler artifacts to produce cleaner C code."""
    lines = code.split("\n")
    cleaned = []
    for line in lines:
        # Remove radare2 address annotations like "0x00401234  "
        line = re.sub(r"^\s*0x[0-9a-fA-F]+\s*", "", line)
        # Strip sym.imp. prefixes -> bare function names
        line = re.sub(r"\bsym\.imp\.(\w+)", r"\1", line)
        # Strip sym. prefixes for internal symbols
        line = re.sub(r"\bsym\.(\w+)", r"\1", line)
        # Strip obj. prefixes for data objects
        line = re.sub(r"\bobj\.(\w+)", r"\1", line)
        # Strip str. prefixes for string references
        line = re.sub(r"\bstr\.(\w+)", r'"\1"', line)
        # Remove radare2 inline comments that aren't C-style
        line = re.sub(r"\s*;\s*0x[0-9a-fA-F]+\s*$", "", line)
        cleaned.append(line)
    return "\n".join(cleaned)


class ProjectWriter:
    """Writes reconstructed C source files to disk in a project layout."""

    def __init__(self, output_dir: str, binary_info: Dict):
        self.output_dir = output_dir
        self.binary_info = binary_info
        self.logger = logging.getLogger(__name__)

    def compute_groups(
        self,
        decompiled: Dict[str, Dict],
        call_graph: Dict[str, List[str]],
        rename_map: RenameMap,
    ) -> Dict[str, List[str]]:
        """Group functions into logical source files using connected components.

        Returns dict mapping filename -> list of function names.
        """
        # Build undirected adjacency list
        all_funcs = set(decompiled.keys())
        adj: Dict[str, Set[str]] = {name: set() for name in all_funcs}

        for caller, callees in call_graph.items():
            if caller not in all_funcs:
                continue
            for callee in callees:
                if callee in all_funcs:
                    adj[caller].add(callee)
                    adj[callee].add(caller)

        # Find connected components via BFS
        visited: Set[str] = set()
        components: List[List[str]] = []

        for func_name in all_funcs:
            if func_name in visited:
                continue
            component = []
            queue = [func_name]
            while queue:
                current = queue.pop(0)
                if current in visited:
                    continue
                visited.add(current)
                component.append(current)
                for neighbor in adj.get(current, set()):
                    if neighbor not in visited:
                        queue.append(neighbor)
            components.append(component)

        # Build file groups
        groups: Dict[str, List[str]] = {}

        # Check if main exists
        main_funcs = [f for f in all_funcs if "main" in f.lower()]

        if main_funcs:
            # Find the component containing main
            main_name = main_funcs[0]
            for comp in components:
                if main_name in comp:
                    groups["main.c"] = comp
                    components.remove(comp)
                    break

        # If too many small components, merge into fewer files by address range
        if len(components) > 20:
            # Sort all remaining functions by address and split into chunks
            remaining = []
            for comp in components:
                remaining.extend(comp)
            remaining.sort(key=lambda f: decompiled.get(f, {}).get("address", "0x0"))
            chunk_size = max(1, len(remaining) // 10)
            for i in range(0, len(remaining), chunk_size):
                chunk = remaining[i : i + chunk_size]
                groups[f"module_{i // chunk_size + 1}.c"] = chunk
        else:
            # Assign each component to a file
            module_idx = 1
            utilities = []
            for comp in components:
                if len(comp) >= 3:
                    # Try to name the file after the most prominent function
                    prominent = comp[0]
                    for f in comp:
                        renamed = rename_map.function_renames.get(f, f)
                        if renamed != f and not renamed.startswith("func_"):
                            prominent = renamed
                            break
                    # Sanitize filename
                    file_name = re.sub(r"[^a-zA-Z0-9_]", "_", prominent)
                    if file_name in groups:
                        file_name = f"module_{module_idx}"
                    groups[f"{file_name}.c"] = comp
                    module_idx += 1
                else:
                    utilities.extend(comp)

            if utilities:
                groups["utilities.c"] = utilities

        return groups

    def write_project(
        self,
        groups: Dict[str, List[str]],
        decompiled: Dict[str, Dict],
        rename_map: RenameMap,
        imports: List[Dict],
        single_file: bool = False,
    ):
        """Write the full project structure to disk."""
        os.makedirs(self.output_dir, exist_ok=True)

        if single_file:
            self._write_single_file(decompiled, rename_map, imports)
        else:
            self._write_multi_file(groups, decompiled, rename_map, imports)

        self._write_makefile(groups if not single_file else {"reconstructed.c": []})
        self.logger.info(f"Project written to {self.output_dir}")

    def _write_single_file(
        self,
        decompiled: Dict[str, Dict],
        rename_map: RenameMap,
        imports: List[Dict],
    ):
        """Write all functions into a single .c and .h file."""
        header_path = os.path.join(self.output_dir, "reconstructed.h")
        source_path = os.path.join(self.output_dir, "reconstructed.c")

        header_content = self._generate_header(decompiled, rename_map, imports)
        with open(header_path, "w", encoding="utf-8") as f:
            f.write(header_content)

        source_lines = [
            f"/* Reconstructed from: {self.binary_info.get('file_name', 'unknown')} */",
            f"/* Architecture: {self.binary_info.get('architecture', 'unknown')} */",
            "",
            '#include "reconstructed.h"',
            "",
        ]
        for func_name, data in decompiled.items():
            code = data.get("renamed_code", data.get("code", ""))
            original_addr = data.get("address", "unknown")
            source_lines.append(f"/* Original: {func_name} @ {original_addr} */")
            source_lines.append(code)
            source_lines.append("")

        with open(source_path, "w", encoding="utf-8") as f:
            f.write("\n".join(source_lines))

    def _write_multi_file(
        self,
        groups: Dict[str, List[str]],
        decompiled: Dict[str, Dict],
        rename_map: RenameMap,
        imports: List[Dict],
    ):
        """Write grouped .c files and header files."""
        include_dir = os.path.join(self.output_dir, "include")
        src_dir = os.path.join(self.output_dir, "src")
        os.makedirs(include_dir, exist_ok=True)
        os.makedirs(src_dir, exist_ok=True)

        # Write types.h and functions.h
        header_content = self._generate_header(decompiled, rename_map, imports)
        with open(os.path.join(include_dir, "functions.h"), "w", encoding="utf-8") as f:
            f.write(header_content)

        types_content = self._generate_types_header(imports)
        with open(os.path.join(include_dir, "types.h"), "w", encoding="utf-8") as f:
            f.write(types_content)

        # Write each source file
        for filename, func_names in groups.items():
            source_lines = [
                f"/* Reconstructed from: {self.binary_info.get('file_name', 'unknown')} */",
                f"/* Architecture: {self.binary_info.get('architecture', 'unknown')} */",
                "",
                '#include "../include/types.h"',
                '#include "../include/functions.h"',
                "",
            ]
            for func_name in func_names:
                data = decompiled.get(func_name, {})
                code = data.get("renamed_code", data.get("code", ""))
                original_addr = data.get("address", "unknown")
                source_lines.append(f"/* Original: {func_name} @ {original_addr} */")
                source_lines.append(code)
                source_lines.append("")

            with open(os.path.join(src_dir, filename), "w", encoding="utf-8") as f:
                f.write("\n".join(source_lines))

    def _generate_header(
        self,
        decompiled: Dict[str, Dict],
        rename_map: RenameMap,
        imports: List[Dict],
    ) -> str:
        """Generate a header file with function prototypes."""
        guard = re.sub(
            r"[^A-Z0-9]", "_", self.binary_info.get("file_name", "BINARY").upper()
        )
        guard = f"{guard}_FUNCTIONS_H"

        lines = [
            f"#ifndef {guard}",
            f"#define {guard}",
            "",
            '#include "types.h"',
            "",
            f"/* Reconstructed function prototypes for: {self.binary_info.get('file_name', 'unknown')} */",
            "",
        ]

        for func_name in sorted(decompiled.keys()):
            data = decompiled[func_name]
            renamed = rename_map.function_renames.get(func_name, func_name)
            address = data.get("address", "unknown")
            lines.append(f"/* {address} */ void {renamed}(void);")

        lines.extend(["", f"#endif /* {guard} */", ""])
        return "\n".join(lines)

    def _generate_types_header(self, imports: List[Dict]) -> str:
        """Generate types.h with standard includes based on detected imports."""
        lines = [
            "#ifndef TYPES_H",
            "#define TYPES_H",
            "",
        ]

        # Determine which headers are needed from imports
        needed_headers: Set[str] = set()
        for imp in imports:
            bare_name = RenameMap._strip_import_prefix(imp.get("name", ""))
            header = IMPORT_TO_HEADER.get(bare_name)
            if header:
                needed_headers.add(header)

        # Always include these basics
        needed_headers.update({"stdint.h", "stddef.h"})

        for header in sorted(needed_headers):
            lines.append(f"#include <{header}>")

        lines.extend(
            [
                "",
                "/* Common type aliases used by decompilers */",
                "typedef unsigned char  uint8;",
                "typedef unsigned short uint16;",
                "typedef unsigned int   uint32;",
                "typedef unsigned long long uint64;",
                "typedef signed char    int8;",
                "typedef short          int16;",
                "typedef int            int32;",
                "typedef long long      int64;",
                "",
                "#endif /* TYPES_H */",
                "",
            ]
        )
        return "\n".join(lines)

    def _write_makefile(self, groups: Dict[str, List[str]]):
        """Write a stub Makefile for SAST tool discovery."""
        lines = [
            "# Auto-generated Makefile for SAST scanner compatibility",
            f"# Reconstructed from: {self.binary_info.get('file_name', 'unknown')}",
            "",
            "CC = gcc",
            "CFLAGS = -Wall -Wextra",
            "",
        ]

        source_files = " ".join(
            f"src/{f}" if "/" not in f else f for f in groups.keys()
        )
        lines.extend(
            [
                f"SOURCES = {source_files}",
                "",
                "all:",
                "\t@echo 'This project is reconstructed from a binary and is not meant to compile.'",
                "\t@echo 'Use a SAST scanner to analyze the source files.'",
                "",
            ]
        )

        with open(
            os.path.join(self.output_dir, "Makefile"), "w", encoding="utf-8"
        ) as f:
            f.write("\n".join(lines))


class Reconstructor:
    """Orchestrates the full binary reconstruction pipeline."""

    def __init__(self, radare: RadareAnalyzer, ai_analyzer: AIAnalyzer):
        self.radare = radare
        self.ai = ai_analyzer
        self.logger = logging.getLogger(__name__)

    def run(
        self,
        file_path: str,
        output_dir: str,
        decompiler: str = "auto",
        no_rename: bool = False,
        single_file: bool = False,
        force: bool = False,
        max_function_size: int = 10000,
    ) -> bool:
        """Run the full reconstruction pipeline.

        Returns True on success, False on failure.
        """
        try:
            file_path = os.path.abspath(file_path)

            if not os.path.exists(file_path):
                self.logger.error(f"File not found: {file_path}")
                return False

            # Handle output directory
            if os.path.exists(output_dir):
                if not force:
                    print(
                        f"{Fore.RED}Output directory already exists: {output_dir}\n"
                        f"Use --force to overwrite.{Style.RESET_ALL}"
                    )
                    return False
                shutil.rmtree(output_dir)

            print(f"{Fore.CYAN}Reconstructing: {file_path}{Style.RESET_ALL}")

            # Step 1: Open binary and extract metadata
            if not self.radare.open_binary(file_path):
                self.logger.error("Failed to open binary with radare2")
                return False

            binary_info = self.radare.get_binary_info(file_path)
            if not binary_info:
                self.logger.error("Failed to extract binary information")
                return False

            print(f"  Architecture: {binary_info.get('architecture', 'unknown')}")
            print(f"  Format: {binary_info.get('format', 'unknown')}")

            # Step 2: Get functions and imports
            functions = self.radare.get_functions_list()
            if not functions:
                print(f"{Fore.YELLOW}No functions found in binary.{Style.RESET_ALL}")
                return True

            imports = self.radare.get_imports()
            import_names = [imp.get("name", "") for imp in imports]

            print(f"  Found {len(functions)} functions, {len(imports)} imports")

            # Step 3: Decompile all functions
            print(f"{Fore.BLUE}Decompiling functions...{Style.RESET_ALL}")
            decompiled: Dict[str, Dict] = {}
            skipped = 0

            for func in tqdm(functions, desc="Decompiling", unit="func"):
                name = func.get("name", "")
                address = func.get("address", "")
                size = func.get("size", 0)

                # Skip import trampolines and tiny thunks
                if any(name.startswith(p) for p in ("sym.imp.", "imp.", "reloc.")):
                    skipped += 1
                    continue
                if size < 16:
                    skipped += 1
                    continue
                if size > max_function_size:
                    skipped += 1
                    continue

                code = self.radare.decompile_function(address, decompiler)
                if not code or len(code.strip()) < 10:
                    skipped += 1
                    continue

                # Clean decompiler artifacts
                code = clean_decompiler_output(code)

                decompiled[name] = {
                    "code": code,
                    "address": address,
                    "size": size,
                    "info": func,
                }

            print(f"  Decompiled {len(decompiled)} functions (skipped {skipped})")

            if not decompiled:
                print(
                    f"{Fore.YELLOW}No functions could be decompiled.{Style.RESET_ALL}"
                )
                return False

            # Step 4: Build call graph
            print(f"{Fore.BLUE}Building call graph...{Style.RESET_ALL}")
            call_graph = self.radare.get_call_graph(functions)

            # Step 5: AI renaming
            rename_map = RenameMap()
            rename_map.set_imports(import_names)

            if not no_rename:
                self._do_function_renaming(decompiled, rename_map)
                self._do_variable_renaming(decompiled, rename_map)
            else:
                print(
                    f"{Fore.YELLOW}Skipping AI renaming (--no-rename){Style.RESET_ALL}"
                )

            # Step 6: Apply all renames and produce final code
            for func_name, data in decompiled.items():
                code = data["code"]
                code = rename_map.apply_function_renames(code)
                code = rename_map.apply_variable_renames(code, func_name)
                data["renamed_code"] = code

            # Step 7: Write project files
            print(f"{Fore.BLUE}Writing project files...{Style.RESET_ALL}")
            writer = ProjectWriter(output_dir, binary_info)
            groups = writer.compute_groups(decompiled, call_graph, rename_map)
            writer.write_project(groups, decompiled, rename_map, imports, single_file)

            # Step 8: Summary
            file_count = len(groups) + 2 if not single_file else 2  # +headers
            renamed_count = len(rename_map.function_renames)
            print(f"\n{Fore.GREEN}Reconstruction complete!{Style.RESET_ALL}")
            print(f"  Output: {output_dir}")
            print(f"  Functions decompiled: {len(decompiled)}")
            print(f"  Functions renamed: {renamed_count}")
            print(f"  Source files written: {file_count}")

            return True

        except Exception as e:
            self.logger.error(f"Reconstruction failed: {e}")
            return False
        finally:
            self.radare.close()

    def _do_function_renaming(self, decompiled: Dict[str, Dict], rename_map: RenameMap):
        """Batch-rename auto-generated function names via AI."""
        # Collect functions that need renaming
        to_rename = []
        for func_name, data in decompiled.items():
            if rename_map.should_rename_function(func_name):
                to_rename.append({"name": func_name, "code": data["code"]})

        if not to_rename:
            print("  No auto-generated function names to rename.")
            return

        print(
            f"{Fore.BLUE}Renaming {len(to_rename)} functions via AI...{Style.RESET_ALL}"
        )

        # Process in batches of 12
        batch_size = 12
        for i in tqdm(
            range(0, len(to_rename), batch_size), desc="Function renaming", unit="batch"
        ):
            batch = to_rename[i : i + batch_size]
            try:
                renames = self.ai.rename_functions_batch(batch)
                for old_name, new_name in renames.items():
                    rename_map.add_function_rename(old_name, new_name)
            except Exception as e:
                self.logger.warning(f"Function rename batch failed: {e}")

        rename_map.resolve_conflicts()
        print(f"  Renamed {len(rename_map.function_renames)} functions")

    def _do_variable_renaming(self, decompiled: Dict[str, Dict], rename_map: RenameMap):
        """Rename auto-generated variable names per-function via AI."""
        # Only rename variables in functions that have auto-generated var names.
        # Covers both radare2-native patterns (var_8h, local_20h, arg_8h) and
        # Ghidra/pdg patterns (uVar1, iVar3, puVar5, uStack_20, auStack_18,
        # iStack_c, param_1, unaff_retaddr).
        candidates = []
        var_pattern = re.compile(
            r"\b("
            r"var_[0-9a-fA-F]+h?"           # radare2: var_8h, var_10h
            r"|local_[0-9a-fA-F]+h?"         # radare2: local_20h
            r"|arg_[0-9a-fA-F]+h?"           # radare2: arg_8h
            r"|[ipufa]?[uia]?Var\d+"         # ghidra: uVar1, iVar3, puVar5, auVar2
            r"|[ipufa]?[uia]?Stack_[0-9a-fA-F]+"  # ghidra: uStack_20, iStack_c, auStack_18
            r"|param_\d+"                    # ghidra: param_1, param_2
            r"|unaff_\w+"                    # ghidra: unaff_retaddr
            r")\b"
        )

        for func_name, data in decompiled.items():
            code = data["code"]
            # Apply function renames first so AI sees descriptive function names
            code = rename_map.apply_function_renames(code)
            if var_pattern.search(code) and data.get("size", 0) >= 32:
                candidates.append((func_name, code))

        if not candidates:
            print("  No auto-generated variables to rename.")
            return

        print(
            f"{Fore.BLUE}Renaming variables in {len(candidates)} functions via AI...{Style.RESET_ALL}"
        )

        for func_name, code in tqdm(candidates, desc="Variable renaming", unit="func"):
            try:
                display_name = rename_map.function_renames.get(func_name, func_name)
                var_renames = self.ai.rename_variables(code, display_name)
                if var_renames:
                    # Filter out any renames that would create C keyword conflicts
                    safe_renames = {
                        k: v for k, v in var_renames.items() if v not in C_KEYWORDS
                    }
                    rename_map.add_variable_renames(func_name, safe_renames)
            except Exception as e:
                self.logger.warning(f"Variable rename failed for {func_name}: {e}")

        total_var_renames = sum(len(v) for v in rename_map.variable_renames.values())
        print(
            f"  Renamed {total_var_renames} variables across {len(rename_map.variable_renames)} functions"
        )
