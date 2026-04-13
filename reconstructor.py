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
    """Clean up radare2 / Ghidra decompiler artifacts to produce cleaner C code.

    The goal is output that reads as close to hand-written C as possible so
    that SAST scanners and human reviewers can work with it directly.
    """
    lines = code.split("\n")
    cleaned: List[str] = []
    for line in lines:
        # ── Drop pure-noise lines ──────────────────────────────────────
        stripped = line.strip()

        # Remove radare2 section annotations ("// [06] -r-x section size …")
        if re.match(r"^//\s*\[\d+\]", stripped):
            continue
        # Remove Ghidra/r2 WARNING comments that leak decompiler internals
        if stripped.startswith("// WARNING:"):
            continue

        # ── Symbol prefix cleanup ──────────────────────────────────────
        # sym.imp.printf  →  printf
        line = re.sub(r"\bsym\.imp\.(\w+)", r"\1", line)
        # sym._init  →  _init
        line = re.sub(r"\bsym\.(\w+)", r"\1", line)
        # loc.imp.__register_frame_info → __register_frame_info
        line = re.sub(r"\bloc\.imp\.(\w+)", r"\1", line)
        line = re.sub(r"\bloc\.(\w+)", r"\1", line)
        # reloc. prefixes
        line = re.sub(r"\breloc\.(\w+)", r"\1", line)
        # obj. prefixes for data objects
        line = re.sub(r"\bobj\.(\w+)", r"\1", line)
        # str. prefixes → C string literals (handle dots/underscores in name)
        line = re.sub(r"\bstr\.([\w.]+)", _str_ref_to_literal, line)

        # ── Address / hex annotations ──────────────────────────────────
        # Leading address annotations "0x00401234  code…"
        line = re.sub(r"^\s*0x[0-9a-fA-F]+\s+", "", line)
        # Trailing r2 address comments  ";  0x401234"
        line = re.sub(r"\s*;\s*0x[0-9a-fA-F]+\s*$", "", line)

        # ── Minor cosmetic fixes ───────────────────────────────────────
        # Collapse " + -" into " - " (artifact of negative offsets)
        line = line.replace(" + -", " - ")

        cleaned.append(line)

    return "\n".join(cleaned)


def _str_ref_to_literal(m: re.Match) -> str:
    """Convert a ``str.XXX`` reference into a C string literal.

    Radare2 encodes special characters in string flag names:
    dots → ``.``, underscores → ``_``, etc.  This reverses the most
    common encodings to produce a readable literal.
    """
    raw = m.group(1)
    # Radare2 replaces spaces with underscores and dots with dots
    readable = raw.replace("_", " ").replace(".", " ")
    # Escape for C
    readable = readable.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{readable}"'


def _topo_sort_functions(
    func_names: List[str], call_graph: Dict[str, List[str]]
) -> List[str]:
    """Topological sort so callees are defined before callers within a file.

    Falls back to the original order for any cycle.
    """
    name_set = set(func_names)
    # Build in-file adjacency: caller → callees that are in the same file
    adj: Dict[str, List[str]] = {n: [] for n in func_names}
    in_degree: Dict[str, int] = {n: 0 for n in func_names}

    for caller in func_names:
        for callee in call_graph.get(caller, []):
            if callee in name_set and callee != caller:
                adj[caller].append(callee)
                in_degree[callee] = in_degree.get(callee, 0) + 1

    # Kahn's algorithm — we want callees (in_degree == 0) first
    queue = [n for n in func_names if in_degree.get(n, 0) == 0]
    ordered: List[str] = []
    while queue:
        node = queue.pop(0)
        ordered.append(node)
        for callee in adj.get(node, []):
            in_degree[callee] -= 1
            if in_degree[callee] == 0:
                queue.append(callee)

    # If there's a cycle, append anything we missed in original order
    if len(ordered) < len(func_names):
        remaining = [n for n in func_names if n not in set(ordered)]
        ordered.extend(remaining)

    # Reverse: we want callees printed first (leaves first)
    ordered.reverse()
    return ordered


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
        strings: List[Dict] = None,
        data_objects: List[Dict] = None,
        detected_types: List[str] = None,
        exports: List[Dict] = None,
        signatures: Dict[str, str] = None,
        call_graph: Dict[str, List[str]] = None,
        ai_defines: List[str] = None,
    ):
        """Write the full project structure to disk."""
        os.makedirs(self.output_dir, exist_ok=True)

        common = dict(
            strings=strings,
            data_objects=data_objects,
            detected_types=detected_types,
            exports=exports,
            signatures=signatures,
            call_graph=call_graph,
            ai_defines=ai_defines,
        )

        if single_file:
            self._write_single_file(
                decompiled,
                rename_map,
                imports,
                **common,
            )
        else:
            self._write_multi_file(
                groups,
                decompiled,
                rename_map,
                imports,
                **common,
            )

        has_globals = bool(strings or data_objects)
        effective_groups = groups if not single_file else {"reconstructed.c": []}
        self._write_build_files(effective_groups, has_globals=has_globals)
        self.logger.info(f"Project written to {self.output_dir}")

    def _write_single_file(
        self,
        decompiled: Dict[str, Dict],
        rename_map: RenameMap,
        imports: List[Dict],
        strings: List[Dict] = None,
        data_objects: List[Dict] = None,
        detected_types: List[str] = None,
        exports: List[Dict] = None,
        signatures: Dict[str, str] = None,
        call_graph: Dict[str, List[str]] = None,
        ai_defines: List[str] = None,
    ):
        """Write all functions into a single .c and .h file."""
        header_path = os.path.join(self.output_dir, "reconstructed.h")
        source_path = os.path.join(self.output_dir, "reconstructed.c")

        # Header combines types + function prototypes
        types_content = self._generate_types_header(
            imports,
            detected_types=detected_types,
            exports=exports,
            ai_defines=ai_defines,
        )
        header_content = self._generate_header(
            decompiled,
            rename_map,
            imports,
            signatures=signatures,
        )
        with open(header_path, "w", encoding="utf-8") as f:
            f.write(types_content)
            f.write("\n")
            f.write(header_content)

        source_lines = [
            f"/* Reconstructed from: {self.binary_info.get('file_name', 'unknown')} */",
            f"/* Architecture: {self.binary_info.get('architecture', 'unknown')} */",
            "",
            '#include "reconstructed.h"',
            "",
        ]

        # String constants
        source_lines.extend(self._generate_string_constants(strings))
        # Data objects / tables
        source_lines.extend(self._generate_data_objects(data_objects))

        # Functions in topological order
        ordered = _topo_sort_functions(list(decompiled.keys()), call_graph or {})
        for func_name in ordered:
            data = decompiled.get(func_name, {})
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
        strings: List[Dict] = None,
        data_objects: List[Dict] = None,
        detected_types: List[str] = None,
        exports: List[Dict] = None,
        signatures: Dict[str, str] = None,
        call_graph: Dict[str, List[str]] = None,
        ai_defines: List[str] = None,
    ):
        """Write grouped .c files and header files."""
        include_dir = os.path.join(self.output_dir, "include")
        src_dir = os.path.join(self.output_dir, "src")
        os.makedirs(include_dir, exist_ok=True)
        os.makedirs(src_dir, exist_ok=True)

        # Write types.h (includes, type aliases, structs, import externs)
        types_content = self._generate_types_header(
            imports,
            detected_types=detected_types,
            exports=exports,
            ai_defines=ai_defines,
        )
        with open(os.path.join(include_dir, "types.h"), "w", encoding="utf-8") as f:
            f.write(types_content)

        # Write functions.h (forward declarations for all decompiled functions)
        header_content = self._generate_header(
            decompiled,
            rename_map,
            imports,
            signatures=signatures,
        )
        with open(os.path.join(include_dir, "functions.h"), "w", encoding="utf-8") as f:
            f.write(header_content)

        # Write globals.h + globals.c (string constants and data objects)
        has_globals = strings or data_objects
        if has_globals:
            globals_h = self._generate_globals_header(strings, data_objects)
            with open(
                os.path.join(include_dir, "globals.h"), "w", encoding="utf-8"
            ) as f:
                f.write(globals_h)

            globals_lines = [
                f"/* Reconstructed from: {self.binary_info.get('file_name', 'unknown')} */",
                "/* Global string constants and data objects */",
                "",
                '#include "../include/types.h"',
                '#include "../include/globals.h"',
                "",
            ]
            globals_lines.extend(self._generate_string_constants(strings))
            globals_lines.extend(self._generate_data_objects(data_objects))

            with open(os.path.join(src_dir, "globals.c"), "w", encoding="utf-8") as f:
                f.write("\n".join(globals_lines))

        # Write each source file
        for filename, func_names in groups.items():
            # Topological-sort functions within the file so callees come
            # before callers, reducing the need for forward declarations.
            ordered = _topo_sort_functions(func_names, call_graph or {})

            source_lines = [
                f"/* Reconstructed from: {self.binary_info.get('file_name', 'unknown')} */",
                f"/* Architecture: {self.binary_info.get('architecture', 'unknown')} */",
                "",
                '#include "../include/types.h"',
                '#include "../include/functions.h"',
            ]
            if has_globals:
                source_lines.append('#include "../include/globals.h"')
            source_lines.append("")

            for func_name in ordered:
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
        signatures: Dict[str, str] = None,
    ) -> str:
        """Generate a header file with function prototypes."""
        signatures = signatures or {}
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

            # Prefer radare2-recovered signature, fall back to code parsing
            r2_sig = signatures.get(func_name, "")
            if r2_sig:
                proto = self._apply_rename_to_signature(r2_sig, renamed)
            else:
                proto = self._extract_prototype(
                    data.get("renamed_code", data.get("code", "")), renamed
                )
            lines.append(f"/* {address} */ {proto};")

        lines.extend(["", f"#endif /* {guard} */", ""])
        return "\n".join(lines)

    @staticmethod
    def _apply_rename_to_signature(sig: str, display_name: str) -> str:
        """Replace the function name inside a radare2 signature with the renamed version."""
        # Signature looks like "int fcn.00001234(int arg1, char *arg2)"
        m = re.match(r"^([\w][\w\s\*]*?)\s+\w[\w.]*\s*(\(.*\))$", sig)
        if m:
            return f"{m.group(1).strip()} {display_name}{m.group(2)}"
        return f"void {display_name}(void)"

    def _generate_types_header(
        self,
        imports: List[Dict],
        detected_types: List[str] = None,
        exports: List[Dict] = None,
        ai_defines: List[str] = None,
    ) -> str:
        """Generate types.h with standard includes, type aliases, detected structs,
        #define macros, and extern declarations for imported library functions."""
        detected_types = detected_types or []
        exports = exports or []

        lines = [
            "#ifndef TYPES_H",
            "#define TYPES_H",
            "",
        ]

        # ── Standard library includes ──────────────────────────────────
        needed_headers: Set[str] = set()
        for imp in imports:
            bare_name = RenameMap._strip_import_prefix(imp.get("name", ""))
            header = IMPORT_TO_HEADER.get(bare_name)
            if header:
                needed_headers.add(header)

        # Always include these basics
        needed_headers.update({"stdint.h", "stddef.h", "stdbool.h"})

        for header in sorted(needed_headers):
            lines.append(f"#include <{header}>")

        # ── Decompiler type aliases ────────────────────────────────────
        lines.extend(
            [
                "",
                "/* Common type aliases used by decompilers */",
                "typedef unsigned char      uint8;",
                "typedef unsigned short     uint16;",
                "typedef unsigned int       uint32;",
                "typedef unsigned long long uint64;",
                "typedef signed char        int8;",
                "typedef short              int16;",
                "typedef int                int32;",
                "typedef long long          int64;",
                "typedef unsigned char      uchar;",
                "typedef unsigned int       uint;",
                "typedef unsigned long      ulong;",
                "typedef int                bool_t;",
                "typedef void*              pointer;",
                "typedef void               code;       /* Ghidra function-pointer target */",
                "typedef unsigned char      byte;",
                "typedef unsigned char      undefined;",
                "typedef unsigned short     undefined2;",
                "typedef unsigned int       undefined4;",
                "typedef unsigned long long undefined8;",
                "",
            ]
        )

        # ── #define macros inferred by AI ──────────────────────────────
        if ai_defines:
            lines.append("/* Constants inferred during reconstruction */")
            for d in ai_defines:
                lines.append(d)
            lines.append("")

        # ── Struct / enum / typedef from radare2 + AI type recovery ────
        if detected_types:
            lines.append("/* Types recovered from binary analysis */")
            lines.append("")
            for typedef in detected_types:
                # Skip built-in / trivial types already covered above
                if any(
                    typedef.strip().startswith(k)
                    for k in ("typedef int ", "typedef char ", "typedef unsigned ")
                ):
                    continue
                lines.append(typedef)
                if not typedef.endswith(";"):
                    lines.append(";")
                lines.append("")

        # ── Extern declarations for imported functions ─────────────────
        import_names_seen: Set[str] = set()
        import_decls = []
        for imp in imports:
            bare = RenameMap._strip_import_prefix(imp.get("name", ""))
            if bare in import_names_seen or not bare:
                continue
            import_names_seen.add(bare)
            import_decls.append(f"extern void {bare}();")

        if import_decls:
            lines.append("/* Imported library functions */")
            for decl in sorted(import_decls):
                lines.append(decl)
            lines.append("")

        # ── Export markers (shared library public API) ─────────────────
        if exports:
            export_names = {e.get("name", "") for e in exports if e.get("name")}
            if export_names:
                lines.append("/* Exported symbols (public API) */")
                lines.append("#ifndef EXPORT")
                lines.append('#define EXPORT __attribute__((visibility("default")))')
                lines.append("#endif")
                lines.append("")

        lines.extend(["#endif /* TYPES_H */", ""])
        return "\n".join(lines)

    def _generate_globals_header(
        self,
        strings: List[Dict] = None,
        data_objects: List[Dict] = None,
    ) -> str:
        """Generate globals.h with extern declarations for string constants
        and data objects so other source files can reference them."""
        lines = [
            "#ifndef GLOBALS_H",
            "#define GLOBALS_H",
            "",
            '#include "types.h"',
            "",
        ]

        # Extern declarations for string constants
        if strings:
            seen_names: Set[str] = set()
            for i, s in enumerate(strings):
                value = s.get("string", "")
                if not value or len(value) < 2:
                    continue
                safe_name = self._make_string_varname(value, i, seen_names)
                lines.append(f"extern const char {safe_name}[];")
            lines.append("")

        # Extern declarations for data objects
        if data_objects:
            for obj in data_objects:
                name = obj.get("name", "")
                size = obj.get("size", 0)
                c_name = re.sub(r"[^a-zA-Z0-9_]", "_", name)
                if c_name and c_name[0].isdigit():
                    c_name = f"data_{c_name}"
                if not c_name or size <= 0:
                    continue
                lines.append(f"extern const uint8_t {c_name}[];")
            lines.append("")

        lines.extend(["#endif /* GLOBALS_H */", ""])
        return "\n".join(lines)

    @staticmethod
    def _extract_prototype(code: str, display_name: str) -> str:
        """Try to extract a function prototype from decompiled code.

        Looks for the first line matching `return_type name(params)` before
        the opening brace.  Falls back to `void display_name(void)`.
        """
        # Match patterns like: int32_t func_name(int param1, char *param2)
        # or: void func_name(void)
        proto_re = re.compile(
            r"^[ \t]*([\w][\w\s\*]*?)\s+"  # return type
            r"(\w+)"  # function name
            r"\s*(\([^)]*\))",  # parameter list
            re.MULTILINE,
        )
        for m in proto_re.finditer(code):
            ret_type = m.group(1).strip()
            params = m.group(3).strip()
            # Skip if this matched a function call inside the body
            # (heuristic: return type should be a type keyword or contain *)
            if ret_type and not ret_type.startswith("//"):
                return f"{ret_type} {display_name}{params}"
        return f"void {display_name}(void)"

    @staticmethod
    def _make_string_varname(value: str, index: int, seen: Set[str]) -> str:
        """Build a unique, readable C variable name from a string's content."""
        # For URLs, use just the path component for a readable name
        text = value
        if "://" in text:
            # "http://linksys.com/jnap/diagnostics/GetPingStatus" → "GetPingStatus"
            path = text.rsplit("/", 1)[-1]
            if path:
                text = path

        # Sanitise to valid C identifier — keep up to 60 chars for readability
        safe = re.sub(r"[^a-zA-Z0-9]", "_", text[:60]).strip("_")
        if not safe or safe[0].isdigit():
            safe = f"s_{safe}"
        safe = f"str_{safe}"

        # Deduplicate
        if safe in seen:
            safe = f"{safe}_{index}"
        seen.add(safe)
        return safe

    @staticmethod
    def _generate_string_constants(strings: List[Dict] = None) -> List[str]:
        """Generate C string constant declarations from binary strings."""
        if not strings:
            return []

        lines = [
            "/* ===== String Constants ===== */",
            "/* Extracted from binary data sections */",
            "",
        ]

        seen_names: Set[str] = set()
        for i, s in enumerate(strings):
            value = s.get("string", "")
            if not value or len(value) < 2:
                continue

            addr = s.get("vaddr", s.get("paddr", 0))
            section = s.get("section", "")
            length = s.get("length", len(value))

            safe_name = ProjectWriter._make_string_varname(value, i, seen_names)

            # Escape the string value for C
            c_escaped = (
                value.replace("\\", "\\\\")
                .replace('"', '\\"')
                .replace("\n", "\\n")
                .replace("\r", "\\r")
                .replace("\t", "\\t")
                .replace("\0", "\\0")
            )

            lines.append(f"/* {hex(addr)} [{section}] len={length} */")
            lines.append(f'const char {safe_name}[] = "{c_escaped}";')
            lines.append("")

        if len(lines) > 3:  # more than just the header
            lines.append("")
        return lines

    @staticmethod
    def _generate_data_objects(data_objects: List[Dict] = None) -> List[str]:
        """Generate C representations of global data objects and tables."""
        if not data_objects:
            return []

        lines = [
            "/* ===== Data Objects / Descriptor Tables ===== */",
            "/* Global data symbols extracted from binary */",
            "",
        ]

        for obj in data_objects:
            name = obj.get("name", "unknown")
            addr = obj.get("address", "0x0")
            size = obj.get("size", 0)
            section = obj.get("section", "")
            hex_bytes = obj.get("hex_bytes", "")

            # Clean the symbol name for C
            c_name = re.sub(r"[^a-zA-Z0-9_]", "_", name)
            if c_name and c_name[0].isdigit():
                c_name = f"data_{c_name}"

            lines.append(f"/* {addr} [{section}] size={size} */")

            if not hex_bytes:
                lines.append(f"uint8_t {c_name}[{size}]; /* no data read */")
                lines.append("")
                continue

            # Convert hex string to byte array initializer
            byte_values = []
            clean_hex = hex_bytes.replace(" ", "").replace("\n", "")
            for j in range(0, len(clean_hex), 2):
                byte_hex = clean_hex[j : j + 2]
                if len(byte_hex) == 2:
                    byte_values.append(f"0x{byte_hex}")

            if not byte_values:
                lines.append(f"uint8_t {c_name}[{size}]; /* empty */")
                lines.append("")
                continue

            # Format as a C byte array, 16 bytes per line
            lines.append(f"const uint8_t {c_name}[{len(byte_values)}] = {{")
            for k in range(0, len(byte_values), 16):
                chunk = byte_values[k : k + 16]
                prefix = "    "
                suffix = "," if k + 16 < len(byte_values) else ""
                lines.append(f"{prefix}{', '.join(chunk)}{suffix}")
            lines.append("};")

            # If the data looks like it could be a string, add a comment
            try:
                raw_bytes = bytes.fromhex(clean_hex)
                if all(32 <= b < 127 or b == 0 for b in raw_bytes):
                    printable = raw_bytes.split(b"\x00")[0].decode(
                        "ascii", errors="replace"
                    )
                    if len(printable) >= 4:
                        lines.append(f'/* Possible string: "{printable}" */')
            except (ValueError, UnicodeDecodeError):
                pass

            lines.append("")

        return lines

    def _write_build_files(
        self,
        groups: Dict[str, List[str]],
        has_globals: bool = False,
    ):
        """Write Makefile and CMakeLists.txt that look like a real C project.

        The build files list every source file so SAST scanners that rely on
        build-system discovery (CodeQL, Coverity, Semgrep) will pick them up.
        """
        binary_name = re.sub(
            r"[^a-zA-Z0-9_]",
            "_",
            os.path.splitext(self.binary_info.get("file_name", "binary"))[0],
        )

        source_files = [f"src/{f}" for f in groups.keys()]
        if has_globals:
            source_files.insert(0, "src/globals.c")

        # ── Makefile ───────────────────────────────────────────────────
        file_name = self.binary_info.get("file_name", "")
        is_shared = any(
            file_name.endswith(ext)
            for ext in (".so", ".dll", ".dylib")
        ) or ".so." in file_name

        mk = [
            f"# Makefile — reconstructed from {self.binary_info.get('file_name', 'unknown')}",
            f"# Architecture: {self.binary_info.get('architecture', 'unknown')}",
            "",
            "CC      ?= gcc",
        ]
        if is_shared:
            mk.append("CFLAGS  ?= -Wall -Wextra -fPIC -Iinclude")
            mk.append(f"TARGET  = {binary_name}.so")
        else:
            mk.append("CFLAGS  ?= -Wall -Wextra -Iinclude")
            mk.append(f"TARGET  = {binary_name}")
        mk.append("")
        mk.append("SOURCES = \\")
        for i, sf in enumerate(source_files):
            end = " \\" if i < len(source_files) - 1 else ""
            mk.append(f"\t{sf}{end}")
        mk.extend(
            [
                "",
                "OBJECTS = $(SOURCES:.c=.o)",
                "",
                "all: $(TARGET)",
                "",
                "$(TARGET): $(OBJECTS)",
                "\t$(CC) $(CFLAGS) -shared -o $@ $^"
                if is_shared
                else "\t$(CC) $(CFLAGS) -o $@ $^",
                "",
                "%.o: %.c",
                "\t$(CC) $(CFLAGS) -c -o $@ $<",
                "",
                "clean:",
                "\trm -f $(OBJECTS) $(TARGET)",
                "",
                ".PHONY: all clean",
                "",
            ]
        )
        with open(
            os.path.join(self.output_dir, "Makefile"), "w", encoding="utf-8"
        ) as f:
            f.write("\n".join(mk))

        # ── CMakeLists.txt ─────────────────────────────────────────────
        file_name = self.binary_info.get("file_name", "")
        is_shared = any(
            file_name.endswith(ext)
            for ext in (".so", ".dll", ".dylib")
        ) or ".so." in file_name

        cmake = [
            "cmake_minimum_required(VERSION 3.10)",
            f"project({binary_name} C)",
            "",
            "set(CMAKE_C_STANDARD 11)",
            "",
            "include_directories(include)",
            "",
        ]
        if is_shared:
            cmake.append("add_library(${PROJECT_NAME} SHARED")
        else:
            cmake.append("add_executable(${PROJECT_NAME}")
        for sf in source_files:
            cmake.append(f"    {sf}")
        cmake.extend(
            [
                ")",
                "",
            ]
        )
        with open(
            os.path.join(self.output_dir, "CMakeLists.txt"), "w", encoding="utf-8"
        ) as f:
            f.write("\n".join(cmake))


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
        no_rewrite: bool = False,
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

            # ── Step 1: Open binary with deep analysis ─────────────────
            if not self.radare.open_binary(file_path, deep=True):
                self.logger.error("Failed to open binary with radare2")
                return False

            binary_info = self.radare.get_binary_info(file_path)
            if not binary_info:
                self.logger.error("Failed to extract binary information")
                return False

            print(f"  Architecture: {binary_info.get('architecture', 'unknown')}")
            print(f"  Format: {binary_info.get('format', 'unknown')}")

            # ── Step 2: Extract all binary metadata ────────────────────
            functions = self.radare.get_functions_list()
            if not functions:
                print(f"{Fore.YELLOW}No functions found in binary.{Style.RESET_ALL}")
                return True

            imports = self.radare.get_imports()
            import_names = [imp.get("name", "") for imp in imports]
            exports = self.radare.get_exports()
            strings = self.radare.get_strings()
            data_symbols = self.radare.get_data_symbols()
            sections = self.radare.get_sections()
            detected_types = self.radare.get_detected_types()

            print(
                f"  Found {len(functions)} functions, {len(imports)} imports, "
                f"{len(exports)} exports"
            )
            print(f"  Found {len(strings)} strings, {len(data_symbols)} data symbols")
            if detected_types:
                print(f"  Recovered {len(detected_types)} type definitions")

            # ── Step 3: Collect function signatures ────────────────────
            print(f"{Fore.BLUE}Extracting function signatures...{Style.RESET_ALL}")
            signatures: Dict[str, str] = {}
            for func in functions:
                name = func.get("name", "")
                address = func.get("address", "")
                sig = self.radare.get_function_signature(address)
                if sig:
                    signatures[name] = sig

            print(f"  Recovered {len(signatures)} function signatures")

            # ── Step 4: Decompile all functions ────────────────────────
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

            # ── Step 5: Build call graph ───────────────────────────────
            print(f"{Fore.BLUE}Building call graph...{Style.RESET_ALL}")
            call_graph = self.radare.get_call_graph(functions)

            # ── Step 5.5: Build binary context for AI prompts ──────────
            func_names = list(decompiled.keys())
            context = self._build_context(
                binary_info, imports, exports, strings, func_names,
            )

            # ── Step 6: AI renaming ────────────────────────────────────
            rename_map = RenameMap()
            rename_map.set_imports(import_names)

            if not no_rename:
                self._do_function_renaming(decompiled, rename_map, context=context)
                self._do_variable_renaming(decompiled, rename_map, context=context)
            else:
                print(
                    f"{Fore.YELLOW}Skipping AI renaming (--no-rename){Style.RESET_ALL}"
                )

            # ── Step 7: Apply all renames and produce final code ───────
            for func_name, data in decompiled.items():
                code = data["code"]
                code = rename_map.apply_function_renames(code)
                code = rename_map.apply_variable_renames(code, func_name)
                data["renamed_code"] = code

            # ── Step 7.5: AI code rewrite ──────────────────────────────
            ai_defines: List[str] = []
            ai_structs: List[str] = []
            if not no_rewrite:
                ai_defines, ai_structs = self._do_code_rewrite(decompiled, context)
            else:
                print(
                    f"{Fore.YELLOW}Skipping AI rewrite (--no-rewrite){Style.RESET_ALL}"
                )

            # ── Step 7.6: AI type inference ────────────────────────────
            if not no_rewrite:
                ai_types = self._do_type_inference(decompiled, context)
            else:
                ai_types = []

            # Merge AI-inferred types with radare2-detected types
            all_types = list(detected_types)
            for t in ai_structs + ai_types:
                if t and t not in all_types:
                    all_types.append(t)

            # ── Step 8: Read data for data symbols ─────────────────────
            data_objects = self._extract_data_objects(data_symbols, sections)

            # ── Step 9: Write project files ────────────────────────────
            print(f"{Fore.BLUE}Writing project files...{Style.RESET_ALL}")
            writer = ProjectWriter(output_dir, binary_info)
            groups = writer.compute_groups(decompiled, call_graph, rename_map)
            writer.write_project(
                groups,
                decompiled,
                rename_map,
                imports,
                single_file,
                strings=strings,
                data_objects=data_objects,
                detected_types=all_types,
                exports=exports,
                signatures=signatures,
                call_graph=call_graph,
                ai_defines=ai_defines,
            )

            # ── Step 10: Summary ───────────────────────────────────────
            # headers + source files + globals.c if present + CMakeLists + Makefile
            has_globals = bool(strings or data_objects)
            file_count = len(groups) + 3  # types.h + functions.h + Makefile
            if not single_file:
                file_count += 1  # CMakeLists.txt
            if has_globals:
                file_count += 2  # globals.h + globals.c
            renamed_count = len(rename_map.function_renames)

            print(f"\n{Fore.GREEN}Reconstruction complete!{Style.RESET_ALL}")
            print(f"  Output: {output_dir}")
            print(f"  Functions decompiled: {len(decompiled)}")
            print(f"  Functions renamed: {renamed_count}")
            if not no_rewrite:
                print(f"  Functions rewritten by AI: {len(decompiled)}")
            print(f"  Strings extracted: {len(strings)}")
            print(f"  Data objects extracted: {len(data_objects)}")
            if all_types:
                print(f"  Types recovered: {len(all_types)}")
            if ai_defines:
                print(f"  #define macros inferred: {len(ai_defines)}")
            print(f"  Files written: {file_count}")

            return True

        except Exception as e:
            self.logger.error(f"Reconstruction failed: {e}")
            return False
        finally:
            self.radare.close()

    def _do_function_renaming(
        self, decompiled: Dict[str, Dict], rename_map: RenameMap, context: str = ""
    ):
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
                renames = self.ai.rename_functions_batch(batch, context=context)
                for old_name, new_name in renames.items():
                    rename_map.add_function_rename(old_name, new_name)
            except Exception as e:
                self.logger.warning(f"Function rename batch failed: {e}")

        rename_map.resolve_conflicts()
        print(f"  Renamed {len(rename_map.function_renames)} functions")

    def _do_variable_renaming(
        self, decompiled: Dict[str, Dict], rename_map: RenameMap, context: str = ""
    ):
        """Rename auto-generated variable names per-function via AI."""
        # Only rename variables in functions that have auto-generated var names.
        # Covers both radare2-native patterns (var_8h, local_20h, arg_8h) and
        # Ghidra/pdg patterns (uVar1, iVar3, puVar5, uStack_20, auStack_18,
        # iStack_c, param_1, unaff_retaddr).
        candidates = []
        var_pattern = re.compile(
            r"\b("
            r"var_[0-9a-fA-F]+h?"  # radare2: var_8h, var_10h
            r"|local_[0-9a-fA-F]+h?"  # radare2: local_20h
            r"|arg_[0-9a-fA-F]+h?"  # radare2: arg_8h
            r"|[ipufa]?[uia]?Var\d+"  # ghidra: uVar1, iVar3, puVar5, auVar2
            r"|[ipufa]?[uia]?Stack_[0-9a-fA-F]+"  # ghidra: uStack_20, iStack_c, auStack_18
            r"|param_\d+"  # ghidra: param_1, param_2
            r"|unaff_\w+"  # ghidra: unaff_retaddr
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
                var_renames = self.ai.rename_variables(code, display_name, context=context)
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

    def _extract_data_objects(
        self, data_symbols: List[Dict], sections: List[Dict]
    ) -> List[Dict]:
        """Extract data objects (globals, tables) by reading their bytes from the binary.

        Returns a list of dicts with keys: name, address, size, section, hex_bytes.
        """
        if not data_symbols:
            return []

        # Build section lookup by address range
        section_map = {}
        for sec in sections:
            start = sec.get("vaddr", sec.get("paddr", 0))
            size = sec.get("vsize", sec.get("size", 0))
            section_map[(start, start + size)] = sec.get("name", "")

        def section_for(addr):
            for (lo, hi), name in section_map.items():
                if lo <= addr < hi:
                    return name
            return ""

        results = []
        for sym in data_symbols:
            name = sym.get("name", "")
            addr = sym.get("vaddr", sym.get("paddr", 0))
            size = sym.get("size", 0)
            if size <= 0 or size > 65536:
                continue
            # Skip unnamed or trivially small symbols
            if not name or name.startswith("_"):
                continue

            hex_bytes = self.radare.read_bytes_at(hex(addr), size)
            results.append(
                {
                    "name": name,
                    "address": hex(addr),
                    "size": size,
                    "section": section_for(addr),
                    "hex_bytes": hex_bytes.strip(),
                }
            )

        return results

    @staticmethod
    def _build_context(
        binary_info: Dict,
        imports: List[Dict],
        exports: List[Dict],
        strings: List[Dict],
        func_names: List[str],
    ) -> str:
        """Build a compact context summary that is prepended to every AI prompt.

        Gives the LLM crucial information about what the binary does so it can
        make informed naming, typing, and rewriting decisions.
        """
        name = binary_info.get("file_name", "unknown")
        arch = binary_info.get("architecture", "unknown")
        fmt = binary_info.get("format", "unknown")

        lines = [f"Binary: {name} ({arch}, {fmt})"]

        # Imports (deduplicated, bare names)
        bare_imports = sorted(
            {RenameMap._strip_import_prefix(i.get("name", "")) for i in imports}
            - {""}
        )
        if bare_imports:
            lines.append(f"Imports: {', '.join(bare_imports[:40])}")

        # Exports
        export_names = sorted(
            {e.get("name", "") for e in exports} - {""}
        )
        if export_names:
            lines.append(f"Exports: {', '.join(export_names[:40])}")

        # Strings — pick the most informative (longer ones, skip tiny ones)
        str_values = [
            s.get("string", "")
            for s in strings
            if len(s.get("string", "")) >= 4
        ]
        # Sort by length descending, take top 50
        str_values.sort(key=len, reverse=True)
        if str_values:
            sample = str_values[:50]
            lines.append(f"Strings (sample): {', '.join(repr(s) for s in sample)}")

        # Function names
        if func_names:
            lines.append(f"Functions ({len(func_names)}): {', '.join(func_names[:60])}")

        return "\n".join(lines)

    def _do_code_rewrite(
        self,
        decompiled: Dict[str, Dict],
        context: str,
    ):
        """AI-powered rewrite of each decompiled function into clean C.

        Mutates decompiled[name]["renamed_code"] in place with the rewritten
        version.  Also collects any struct definitions and #defines the AI
        inferred and returns them.
        """
        # Only rewrite functions with substantial code (skip tiny thunks)
        candidates = [
            (name, data)
            for name, data in decompiled.items()
            if data.get("size", 0) >= 32
            and len(data.get("renamed_code", data.get("code", ""))) > 60
        ]

        if not candidates:
            print("  No functions eligible for AI rewrite.")
            return [], []

        print(
            f"{Fore.BLUE}Rewriting {len(candidates)} functions via AI...{Style.RESET_ALL}"
        )

        all_defines: List[str] = []
        all_structs: List[str] = []

        for func_name, data in tqdm(candidates, desc="AI rewrite", unit="func"):
            code = data.get("renamed_code", data.get("code", ""))
            display_name = func_name
            # Use the renamed name if we have one
            for old, new in getattr(self, "_last_rename_map", {}).items():
                if old == func_name:
                    display_name = new
                    break

            result = self.ai.rewrite_function(code, display_name, context)
            if result:
                rewritten = result.get("code", "")
                if rewritten:
                    data["renamed_code"] = rewritten
                all_defines.extend(result.get("defines", []))
                all_structs.extend(result.get("structs", []))

        # Deduplicate
        all_defines = list(dict.fromkeys(all_defines))
        all_structs = list(dict.fromkeys(all_structs))

        print(f"  Rewrote {len(candidates)} functions")
        if all_structs:
            print(f"  AI inferred {len(all_structs)} type definitions")
        if all_defines:
            print(f"  AI suggested {len(all_defines)} #define macros")

        return all_defines, all_structs

    def _do_type_inference(
        self,
        decompiled: Dict[str, Dict],
        context: str,
    ) -> List[str]:
        """Ask the AI to infer struct/enum/typedef definitions from all decompiled code."""
        # Collect function code samples — prioritise larger functions
        samples = []
        for _name, data in sorted(
            decompiled.items(),
            key=lambda kv: kv[1].get("size", 0),
            reverse=True,
        ):
            code = data.get("renamed_code", data.get("code", ""))
            if len(code) > 60:
                samples.append(code)

        if not samples:
            return []

        print(f"{Fore.BLUE}Inferring types from decompiled code...{Style.RESET_ALL}")
        types = self.ai.infer_types(samples, context)
        if types:
            print(f"  AI inferred {len(types)} type definitions")
        return types
