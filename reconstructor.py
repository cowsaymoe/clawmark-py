import os
import re
import shutil
import logging
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Set, Tuple
from tqdm import tqdm
from colorama import Fore, Style

import manifest
import validator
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
    "_Alignas",
    "_Alignof",
    "_Atomic",
    "_Generic",
    "_Noreturn",
    "_Static_assert",
    "_Thread_local",
    "asm",
    "__asm__",
    "typeof",
    "__typeof__",
}

# These typedefs are emitted unconditionally by ``_generate_types_header`` and
# therefore occupy C's ordinary identifier namespace in every reconstruction.
# Reserve them before allocating recovered functions or global objects so a
# binary symbol named ``uint32`` cannot create a conflicting declaration.
BUILTIN_TYPE_NAMES = frozenset(
    {
        "uint8",
        "uint16",
        "uint32",
        "uint64",
        "int8",
        "int16",
        "int32",
        "int64",
        "uchar",
        "uint",
        "ulong",
        "bool_t",
        "pointer",
        "code",
        "byte",
        "undefined",
        "undefined1",
        "undefined2",
        "undefined4",
        "undefined8",
        "ushort",
        "float4",
        "float8",
        "float10",
    }
)

# Radare2 decorates symbol names with a namespace prefix ("sym.imp.printf",
# "reloc.stdout", "entry.fini0").  Ghidra's decompiler additionally emits them
# with a leading underscore ("_reloc.stdout").  A dot is not legal in a C
# identifier, so every prefix has to come off before a name reaches the output.
# Longest first — "sym.imp." must win over "sym.".
R2_NAME_PREFIXES = (
    "sym.imp.",
    "loc.imp.",
    "sym.",
    "imp.",
    "reloc.",
    "obj.",
    "loc.",
    "entry.",
    "fcn.",
    "section.",
    "segment.",
)

# Matches a decorated symbol anywhere in a line of code, with or without the
# leading underscore Ghidra adds.  A plain \b anchor does NOT work here: in
# "_reloc.stdout" the underscore is a word character, so there is no word
# boundary before "reloc" and the match never fires.
R2_SYMBOL_RE = re.compile(
    r"(?<![A-Za-z0-9])_?(?:sym|loc)\.imp\.(\w+)"
    r"|(?<![A-Za-z0-9])_?(?:sym|reloc|obj|loc|imp|entry|section|segment)\.(\w+)"
)


def strip_hoisted_definitions(code: str, defines: List[str], types: List[str]) -> str:
    """Remove definitions from a function body that were hoisted into a header.

    ``rewrite_function`` returns the constants and structs it introduced *and*
    usually leaves them inline above the function. Emitting both is a
    redefinition -- "redefinition of 'struct record'" -- so the header copy
    wins and the inline one is dropped.

    Only definitions that were actually hoisted are removed; anything the model
    kept to itself stays where it is, since deleting it would leave the body
    referring to something undeclared.
    """
    hoisted_defines = {d.strip() for d in defines}
    hoisted_type_keys = {type_definition_key(t) for t in types}

    lines = code.split("\n")
    kept: List[str] = []
    index = 0
    while index < len(lines):
        line = lines[index]

        if line.strip() in hoisted_defines:
            index += 1
            continue

        # Redundant extern forward declarations. functions.h already declares
        # every reconstructed function and globals.h every data object, and the
        # model's own version routinely disagrees on a parameter type -- which
        # is a conflicting declaration for a symbol we already got right.
        if re.match(r"^\s*extern\b", line) and line.rstrip().endswith(";"):
            index += 1
            continue

        # A type definition spans until its brace depth returns to zero.
        if (
            re.match(r"^\s*(typedef|struct|union|enum)\b", line)
            and "(" not in (line.split("{")[0])
        ):
            block, depth, cursor = [], 0, index
            while cursor < len(lines):
                block.append(lines[cursor])
                depth += lines[cursor].count("{") - lines[cursor].count("}")
                if depth <= 0 and lines[cursor].rstrip().endswith(";"):
                    break
                cursor += 1
            block_text = "\n".join(block)
            if type_definition_key(block_text) in hoisted_type_keys:
                index = cursor + 1
                continue

        kept.append(line)
        index += 1

    return "\n".join(kept).strip("\n")


def _drop_redundant_signedness(text: str) -> str:
    """Remove ``signed``/``unsigned`` applied to a fixed-width typedef.

    radare2 reports parameters like ``signed int64_t arg1``. A signedness
    specifier cannot be combined with a typedef name, so that is a syntax error
    -- and one that lands in a header included by every source file, taking the
    whole project down with it. ``unsigned int`` and ``signed char`` are real
    types and are left alone.
    """
    return re.sub(r"\b(?:signed|unsigned)\s+(\w+_t)\b", r"\1", text)


def strip_symbol_version(name: str) -> str:
    """Drop an ELF symbol-version suffix (``stdout@@GLIBC_2.2.5`` -> ``stdout``).

    Versioned imports of libc globals otherwise slip past name-based filtering
    and get emitted as byte arrays that conflict with the real declaration in
    the standard headers.
    """
    return name.split("@", 1)[0]


def strip_r2_prefix(name: str) -> str:
    """Remove radare2 namespace prefixes (``sym.imp.``, ``_reloc.``, …) from a name."""
    candidate = name
    # Tolerate Ghidra's leading underscore on decorated names, but only when it
    # actually precedes a known prefix — "_init" must keep its underscore.
    for prefix in R2_NAME_PREFIXES:
        if candidate.startswith(prefix):
            return candidate[len(prefix) :]
        if candidate.startswith("_" + prefix):
            return candidate[len(prefix) + 1 :]
    return candidate


def sanitize_c_identifier(name: str, fallback: str = "func") -> str:
    """Turn any radare2 symbol name into a legal, non-reserved C identifier.

    Radare2 names routinely contain dots (``sym._init``, ``entry.fini0``) which
    are not valid in C.  Anything that reaches a declaration, a definition, or a
    filename must go through here first.
    """
    ident = strip_r2_prefix(name)
    ident = re.sub(r"[^a-zA-Z0-9_]", "_", ident)
    if not ident or ident.strip("_") == "":
        ident = fallback
    if ident[0].isdigit():
        ident = f"{fallback}_{ident}"
    if ident in C_KEYWORDS:
        ident = f"{ident}_"
    return ident


def sanitize_comment_text(value: object) -> str:
    """Keep untrusted metadata on one inert comment line."""
    text = str(value).replace("*/", "* /")
    return "".join(ch if 32 <= ord(ch) < 127 else " " for ch in text).strip()


def _unsafe_force_output_reason(file_path: str, output_dir: str) -> Optional[str]:
    """Explain why recursively deleting ``output_dir`` would be unsafe.

    Both paths are resolved before comparison so aliases such as ``.`` and
    directory symlinks cannot bypass the guard. A reconstruction may replace
    its own output directory, but it must never recursively delete a filesystem
    root, the process's working tree, or the binary it is about to inspect.
    """

    def resolved(path: str) -> str:
        return os.path.normcase(os.path.realpath(os.path.abspath(path)))

    def contains(ancestor: str, descendant: str) -> bool:
        try:
            return os.path.commonpath((ancestor, descendant)) == ancestor
        except ValueError:
            # Different Windows drives cannot contain one another.
            return False

    target = resolved(output_dir)
    input_path = resolved(file_path)
    working_dir = resolved(os.getcwd())
    lexical_target = os.path.normcase(os.path.abspath(output_dir))
    lexical_input = os.path.normcase(os.path.abspath(file_path))
    lexical_working_dir = os.path.normcase(os.path.abspath(os.getcwd()))

    if (
        os.path.dirname(target) == target
        or os.path.dirname(lexical_target) == lexical_target
    ):
        return "it resolves to a filesystem root"
    if contains(target, working_dir) or contains(lexical_target, lexical_working_dir):
        return "it is the current working directory or one of its ancestors"
    if contains(target, input_path) or contains(lexical_target, lexical_input):
        return "it contains the input binary"
    return None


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
    "setvbuf": "stdio.h",
    "setbuf": "stdio.h",
    "fflush": "stdio.h",
    "vfprintf": "stdio.h",
    "vsprintf": "stdio.h",
    "vsnprintf": "stdio.h",
    "vprintf": "stdio.h",
    "fgetc": "stdio.h",
    "fputc": "stdio.h",
    "ungetc": "stdio.h",
    "feof": "stdio.h",
    "ferror": "stdio.h",
    "clearerr": "stdio.h",
    "freopen": "stdio.h",
    "remove": "stdio.h",
    "rename": "stdio.h",
    "tmpfile": "stdio.h",
    "popen": "stdio.h",
    "pclose": "stdio.h",
    "fdopen": "stdio.h",
    "fileno": "stdio.h",
    "getline": "stdio.h",
    "malloc": "stdlib.h",
    "calloc": "stdlib.h",
    "realloc": "stdlib.h",
    "free": "stdlib.h",
    "exit": "stdlib.h",
    "abort": "stdlib.h",
    "atexit": "stdlib.h",
    "on_exit": "stdlib.h",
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
    "strndup": "string.h",
    "strnlen": "string.h",
    "strcspn": "string.h",
    "strspn": "string.h",
    "strpbrk": "string.h",
    "strerror": "string.h",
    "memchr": "string.h",
    "strcasecmp": "strings.h",
    "strncasecmp": "strings.h",
    "bzero": "strings.h",
    "isalpha": "ctype.h",
    "isdigit": "ctype.h",
    "isalnum": "ctype.h",
    "isspace": "ctype.h",
    "isupper": "ctype.h",
    "islower": "ctype.h",
    "isprint": "ctype.h",
    "toupper": "ctype.h",
    "tolower": "ctype.h",
    "strtoll": "stdlib.h",
    "strtoull": "stdlib.h",
    "strtod": "stdlib.h",
    "atoll": "stdlib.h",
    "labs": "stdlib.h",
    "div": "stdlib.h",
    "mkstemp": "stdlib.h",
    "realpath": "stdlib.h",
    "setenv": "stdlib.h",
    "unsetenv": "stdlib.h",
    "putenv": "stdlib.h",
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
    "_exit": "unistd.h",
    "usleep": "unistd.h",
    "unlink": "unistd.h",
    "access": "unistd.h",
    "chdir": "unistd.h",
    "getcwd": "unistd.h",
    "getuid": "unistd.h",
    "geteuid": "unistd.h",
    "setuid": "unistd.h",
    "setgid": "unistd.h",
    "fsync": "unistd.h",
    "ftruncate": "unistd.h",
    "alarm": "unistd.h",
    "execv": "unistd.h",
    "execl": "unistd.h",
    "execlp": "unistd.h",
    "execvp": "unistd.h",
    "waitpid": "sys/wait.h",
    "wait": "sys/wait.h",
    "stat": "sys/stat.h",
    "fstat": "sys/stat.h",
    "lstat": "sys/stat.h",
    "chmod": "sys/stat.h",
    "mkdir": "sys/stat.h",
    "umask": "sys/stat.h",
    "fcntl": "fcntl.h",
    "openat": "fcntl.h",
    "socket": "sys/socket.h",
    "connect": "sys/socket.h",
    "bind": "sys/socket.h",
    "listen": "sys/socket.h",
    "accept": "sys/socket.h",
    "send": "sys/socket.h",
    "recv": "sys/socket.h",
    "setsockopt": "sys/socket.h",
    "getsockopt": "sys/socket.h",
    "sendto": "sys/socket.h",
    "recvfrom": "sys/socket.h",
    "shutdown": "sys/socket.h",
    "getaddrinfo": "netdb.h",
    "freeaddrinfo": "netdb.h",
    "gethostbyname": "netdb.h",
    "inet_addr": "arpa/inet.h",
    "inet_ntoa": "arpa/inet.h",
    "inet_pton": "arpa/inet.h",
    "inet_ntop": "arpa/inet.h",
    "htons": "arpa/inet.h",
    "htonl": "arpa/inet.h",
    "ntohs": "arpa/inet.h",
    "ntohl": "arpa/inet.h",
    "syslog": "syslog.h",
    "openlog": "syslog.h",
    "closelog": "syslog.h",
    "dlopen": "dlfcn.h",
    "dlsym": "dlfcn.h",
    "dlclose": "dlfcn.h",
    "dlerror": "dlfcn.h",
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


# Runtime symbols already declared by the generated intrinsics header; emitting
# a second declaration for them would conflict.
RUNTIME_DECLARED = {
    "__dso_handle",
    "__gmon_start__",
    "_ITM_deregisterTMCloneTable",
    "_ITM_registerTMCloneTable",
    "__cxa_finalize",
    "__stack_chk_fail",
    "__frame_base",
}

# C-runtime startup/teardown stubs the toolchain links into every binary.  They
# are compiler-generated boilerplate, identical across programs, and can never
# hold an application vulnerability — so they are excluded from reconstruction
# entirely.  Decompiling them produces some of the worst output in the pipeline
# (pointer arithmetic on linker-provided symbols that r2 mislabels), and paying
# an LLM call per function to rewrite them is wasted money.
CRT_FUNCTIONS = {
    "_start",
    "__libc_start_main",
    "__libc_csu_init",
    "__libc_csu_fini",
    "_init",
    "_fini",
    "__do_global_dtors_aux",
    "__do_global_ctors_aux",
    "register_tm_clones",
    "deregister_tm_clones",
    "frame_dummy",
    "__stack_chk_fail",
    "__gmon_start__",
    "__cxa_finalize",
    "_dl_relocate_static_pie",
    "entry0",
    "fini0",
    "init0",
    "_ITM_registerTMCloneTable",
    "_ITM_deregisterTMCloneTable",
}

# Global objects that the standard headers already declare.  A dynamically
# linked ELF carries copy relocations for these in .bss, so they show up as
# ordinary data symbols — emitting them as byte arrays collides with the real
# declaration (e.g. "const uint8_t stdout[]" vs "FILE *stdout").
# Sections whose contents the program cannot modify at runtime.  Data objects
# living anywhere else (.data, .bss) must not be emitted as `const`, or code
# that writes to them becomes an "assignment of read-only location" error.
READ_ONLY_SECTIONS = (".rodata", ".rdata", ".text", ".init", ".fini")

# Smallest function worth decompiling, in bytes.  Anything below this is a jump
# thunk with no body to analyze.  Kept low deliberately: on a stripped binary an
# aggressive threshold silently discards real application code, and a scanner
# cannot report a vulnerability in a function it never received.
DEFAULT_MIN_FUNCTION_SIZE = 8


def type_definition_key(definition: str) -> str:
    """Identify which type a definition defines, for deduplication.

    Each function is rewritten independently, so several of them commonly
    return the *same* struct or enum -- formatted slightly differently each
    time. Exact-string matching does not catch that, and emitting the same
    ``enum menu_choice`` three times is three redeclaration errors.

    Falls back to the whitespace-normalized text when no name can be found, so
    anonymous definitions still dedupe against exact repeats.
    """
    text = re.sub(r"/\*.*?\*/", " ", definition, flags=re.DOTALL)

    m = re.search(r"\b(struct|union|enum)\s+([A-Za-z_]\w*)", text)
    if m:
        return f"{m.group(1)} {m.group(2)}"

    # "typedef ... name;" -- the defined name is the last identifier.
    if text.lstrip().startswith("typedef"):
        names = re.findall(r"([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*;", text)
        if names:
            return f"typedef {names[-1]}"

    return " ".join(text.split())


def type_definition_names(definition: str) -> Set[str]:
    """Identifiers a type definition introduces into the enclosing scope.

    Enum members are the reason this exists separately from
    ``type_definition_key``: in C they leak into the surrounding scope, so two
    enums with *different tags* but the same members still collide. Struct and
    union fields are scoped to their type and cannot.
    """
    text = re.sub(r"/\*.*?\*/", " ", definition, flags=re.DOTALL)
    text = re.sub(r"//[^\n]*", " ", text)
    names: Set[str] = set()

    tag = re.search(r"\b(struct|union|enum)\s+([A-Za-z_]\w*)", text)
    if tag:
        names.add(f"{tag.group(1)} {tag.group(2)}")

    body = re.search(r"\benum\b[^{]*\{(.*?)\}", text, re.DOTALL)
    if body:
        for member in body.group(1).split(","):
            member_name = re.match(r"\s*([A-Za-z_]\w*)", member)
            if member_name:
                names.add(member_name.group(1))

    if text.lstrip().startswith("typedef"):
        trailing = re.findall(r"([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*;", text)
        if trailing:
            names.add(trailing[-1])

    return names


def dedupe_type_definitions(
    definitions: List[str], reserved_identifiers: Iterable[str] = ()
) -> List[str]:
    """Drop recovered type definitions that would redeclare something.

    Two passes. First collapse definitions of the same named type, keeping the
    longest variant on the assumption it carries field comments the others
    dropped. Then drop anything that still redeclares an identifier an earlier
    definition already introduced -- the case that exact-name matching misses,
    where the model invents ``enum menu_choice`` for one function and
    ``enum menu_option`` for another with identical members.
    """
    best: Dict[str, str] = {}
    order: List[str] = []
    for definition in definitions:
        if not definition:
            continue
        key = type_definition_key(definition)
        if key not in best:
            best[key] = definition
            order.append(key)
        elif len(definition) > len(best[key]):
            best[key] = definition

    kept: List[str] = []
    # Tags (``struct foo``) have their own namespace, while typedef names and
    # enum members collide with functions, objects, and the built-in aliases
    # above. Only seed the ordinary spellings here.
    claimed: Set[str] = {
        name for name in reserved_identifiers if name and " " not in name
    }
    for key in order:
        definition = best[key]
        introduced = type_definition_names(definition) or {key}
        if introduced & claimed:
            continue
        claimed |= introduced
        kept.append(definition)
    return kept


def filter_macro_definitions(
    definitions: Iterable[str], reserved_identifiers: Iterable[str]
) -> List[str]:
    """Keep one macro per non-conflicting preprocessor identifier."""
    claimed = set(reserved_identifiers)
    kept: List[str] = []
    for definition in definitions:
        match = re.match(r"^#define\s+([A-Za-z_]\w*)\b", definition.strip())
        if match is None or match.group(1) in claimed:
            continue
        claimed.add(match.group(1))
        kept.append(definition)
    return kept


def data_object_qualifier(section: str) -> str:
    """Return the C qualifier prefix appropriate for a data object's section."""
    return "const " if section.startswith(READ_ONLY_SECTIONS) else ""


LIBC_GLOBALS = {
    "stdout",
    "stderr",
    "stdin",
    "environ",
    "__environ",
    "errno",
    "optarg",
    "optind",
    "opterr",
    "optopt",
    "timezone",
    "daylight",
    "tzname",
    "sys_errlist",
    "sys_nerr",
    "program_invocation_name",
    "program_invocation_short_name",
}


class RenameMap:
    """Tracks and applies function and variable renames across all decompiled code."""

    def __init__(self):
        self.function_renames: Dict[str, str] = {}
        self.variable_renames: Dict[str, Dict[str, str]] = {}
        self.global_renames: Dict[str, str] = {}
        self._known_imports: Set[str] = set()
        self._reserved_identifiers: Dict[str, str] = {}
        self._default_function_names: Dict[str, str] = {}
        self._ambiguous_function_aliases: Set[str] = set()
        self.ai_function_renames: Set[str] = set()

    def set_imports(self, import_names: List[str]):
        """Register imported function names that should never be renamed."""
        for name in import_names:
            # Strip sym.imp. prefix to get bare name
            bare = self._strip_import_prefix(name)
            self._known_imports.add(bare)
            self._known_imports.add(name)
            if bare:
                self._reserved_identifiers[sanitize_c_identifier(bare)] = "<import>"

    def reserve_function_names(
        self,
        function_names: Iterable[str],
        all_functions: Optional[Iterable[Dict]] = None,
    ):
        """Allocate stable canonical names before accepting AI suggestions.

        Meaningful recovered names have priority over model suggestions. This
        also gives two different radare2 identities whose sanitized spellings
        collide distinct default names before either reaches generated C.
        """
        metadata: Dict[str, Dict] = {}
        if isinstance(function_names, dict):
            metadata = function_names
            names = list(function_names)
        else:
            names = list(function_names)

        identity_records: List[Tuple[str, str, object]] = []
        if all_functions is not None:
            for item in all_functions:
                if not isinstance(item, dict):
                    continue
                name = item.get("name")
                original = item.get("original_name", name)
                if isinstance(name, str) and isinstance(original, str):
                    identity_records.append((name, original, item.get("address")))
        else:
            for name in names:
                data = metadata.get(name, {})
                info = data.get("info", {}) if isinstance(data, dict) else {}
                original = info.get("original_name", name)
                address = data.get("address") if isinstance(data, dict) else None
                identity_records.append((name, original, address))

        identity_by_name: Dict[str, Tuple[str, object]] = {}
        alias_owners: Dict[str, Set[str]] = {}
        for name, original, address in identity_records:
            identity_by_name[name] = (original, address)
            for alias in (
                original,
                strip_r2_prefix(original),
                sanitize_c_identifier(original),
            ):
                if alias:
                    alias_owners.setdefault(alias, set()).add(name)

        ambiguous_aliases = {
            alias for alias, owners in alias_owners.items() if len(owners) > 1
        }
        ambiguous_names = {
            name for alias in ambiguous_aliases for name in alias_owners[alias]
        }
        self._ambiguous_function_aliases.update(ambiguous_aliases)

        for function_name in names:
            if function_name in self._default_function_names:
                continue
            original, address = identity_by_name.get(
                function_name, (function_name, None)
            )
            if function_name in ambiguous_names:
                try:
                    suffix = f"{int(str(address), 0):08x}"
                except (TypeError, ValueError):
                    suffix = sanitize_c_identifier(function_name, fallback="address")
                base = f"{sanitize_c_identifier(original)}__at_{suffix}"
            else:
                base = sanitize_c_identifier(function_name)
            candidate = base
            counter = 2
            while candidate in self._reserved_identifiers:
                candidate = f"{base}_{counter}"
                counter += 1
            self._default_function_names[function_name] = candidate
            self._reserved_identifiers[candidate] = function_name

    def reserve_identifiers(self, identifiers: Iterable[str]):
        """Reserve project-wide ordinary identifiers owned by non-functions."""
        for identifier in identifiers:
            if identifier:
                self._reserved_identifiers.setdefault(identifier, "<global>")

    @property
    def reserved_identifiers(self) -> Set[str]:
        return set(self._reserved_identifiers)

    def default_function_name(self, function_name: str) -> str:
        return self._default_function_names.get(
            function_name, sanitize_c_identifier(function_name)
        )

    @staticmethod
    def _strip_import_prefix(name: str) -> str:
        """Remove radare2 import prefixes like sym.imp. from a name."""
        return strip_r2_prefix(name)

    # Runtime/linker functions that should never be renamed
    # "main" keeps its name because callers and readers expect it; the rest are
    # the CRT stubs, which are excluded from reconstruction anyway.
    _SKIP_FUNCTIONS = CRT_FUNCTIONS | {"main"}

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

    def add_function_rename(
        self, old_name: str, new_name: str, *, renamed_by_ai: bool = False
    ):
        self.function_renames[old_name] = new_name
        if renamed_by_ai:
            self.ai_function_renames.add(old_name)

    def add_variable_renames(self, function_name: str, renames: Dict[str, str]):
        self.variable_renames[function_name] = renames

    def add_global_renames(self, renames: Dict[str, str]):
        self.global_renames.update(renames)

    def resolve_conflicts(self):
        """Deduplicate function names against each other and imported symbols."""
        # An internal function renamed to printf/malloc conflicts with the real
        # declaration and also redirects every intended library call. Reserve
        # both raw and stripped import spellings before allocating names.
        seen = dict(self._reserved_identifiers)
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
            if sanitized in seen and seen[sanitized] != old_name:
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

        # Renames are keyed by the raw radare2 name ("sym.parse_header"), but
        # clean_decompiler_output has already canonicalized that symbol in the
        # code body ("parse_header", or "func_00401234" for an address-only
        # name). Match every boundary spelling so definitions and call sites
        # cannot diverge.
        alias_candidates: Dict[str, Set[str]] = {}
        call_only_aliases: Set[str] = set()
        for old_name, new_name in self.function_renames.items():
            stripped = strip_r2_prefix(old_name)
            for alias in (
                old_name,
                stripped,
                sanitize_c_identifier(old_name),
                self.default_function_name(old_name),
            ):
                if alias:
                    if (
                        alias in self._ambiguous_function_aliases
                        and alias != self.default_function_name(old_name)
                    ):
                        continue
                    alias_candidates.setdefault(alias, set()).add(new_name)
                    owner = self._reserved_identifiers.get(alias)
                    if owner in {"<global>", "<import>"}:
                        call_only_aliases.add(alias)

        # A textual alias claimed by more than one address-backed function is
        # not enough information to choose a target. Leave it unresolved; a
        # caller-specific call graph pass handles aliases with one known target.
        alias_map = {
            alias: next(iter(targets))
            for alias, targets in alias_candidates.items()
            if len(targets) == 1
        }

        aliases = sorted(alias_map, key=len, reverse=True)
        if not aliases:
            return code
        pattern = re.compile(
            r"(?<![\w.])(?:" + "|".join(map(re.escape, aliases)) + r")(?![\w.])"
        )

        def replace_names(syntax: str) -> str:
            def replace(match: re.Match) -> str:
                alias = match.group(0)
                if alias in call_only_aliases and not re.match(
                    r"\s*\(", syntax[match.end() :]
                ):
                    return alias
                return alias_map[alias]

            return pattern.sub(replace, syntax)

        return _transform_c_syntax(code, replace_names)

    def apply_global_renames(self, code: str) -> str:
        """Rewrite recovered object references without stealing call names."""
        if not self.global_renames:
            return code
        aliases = sorted(self.global_renames, key=len, reverse=True)
        pattern = re.compile(
            r"(?<![\w.])(?:" + "|".join(map(re.escape, aliases)) + r")(?![\w.])"
        )

        def replace_names(syntax: str) -> str:
            def replace(match: re.Match) -> str:
                # An import and a recovered object can share a spelling. Calls
                # belong to the function namespace owner; object expressions
                # are rewritten to the allocated global name.
                if re.match(r"\s*\(", syntax[match.end() :]):
                    return match.group(0)
                return self.global_renames[match.group(0)]

            return pattern.sub(replace, syntax)

        return _transform_c_syntax(code, replace_names)

    def apply_variable_renames(self, code: str, function_name: str) -> str:
        """Apply variable renames for a specific function."""
        var_map = self.variable_renames.get(function_name, {})
        if not var_map:
            return code

        aliases = sorted(var_map, key=len, reverse=True)
        pattern = re.compile(
            r"(?<!\w)(?:" + "|".join(map(re.escape, aliases)) + r")(?!\w)"
        )

        def replace_names(syntax: str) -> str:
            return pattern.sub(lambda match: var_map[match.group(0)], syntax)

        return _transform_c_syntax(code, replace_names)


# "puVar7 = puVar7;" — no-op left behind by Ghidra's stack modelling.
_SELF_ASSIGN_RE = re.compile(r"^\s*(\w+)\s*=\s*\1\s*;\s*$")

# Ghidra names raw stack slots "stack0xfffffffffffffff8", where the hex is a
# two's-complement byte offset from the frame base.  Rewriting it as arithmetic
# on __frame_base keeps the meaning and removes an undeclared identifier.
_STACK_SLOT_RE = re.compile(r"(&?)\bstack0x([0-9a-fA-F]+)\b")

# GCC mangles function-local statics as "completed.0".  A dot is not legal in
# an identifier, and the numeric suffix means this can never be a member access.
# The first component must start like a C identifier: ``\w+`` also matched the
# digits in a decimal literal and corrupted ``1.5`` into ``1_5``.
_LOCAL_STATIC_RE = re.compile(r"\b([A-Za-z_]\w*)\.(\d+)\b")

# Calls to functions that were never decompiled keep radare2's raw name,
# "fcn.0001da64".  Those get no rename entry -- only decompiled functions do --
# so the dot survives into the emitted C and stops the file parsing.  The
# Canonicalization uses the same identifier sanitizer as declarations, so a
# call and the matching definition cannot become `fcn_...` and `func_...`.
_UNRESOLVED_FCN_RE = re.compile(r"\bfcn\.([0-9a-fA-F]+)\b")

# Ghidra renders a value returned in registers as an array type, "uchar [16]".
# C cannot return an array, so a prototype built from it does not parse. The
# true type is "N bytes in registers", which has no C spelling; a pointer is
# the least-wrong parseable stand-in.
_ARRAY_RETURN_RE = re.compile(r"^(\s*[A-Za-z_]\w*)\s*\[\s*\d*\s*\]\s+")

# The same artifact on a definition line: "uchar  [16] fcn_0025e238(...)".
# Anchored so that a local array declaration ("uchar buf [8];"), which has a
# name between the type and the brackets, is left alone.
_ARRAY_RETURN_DEF_RE = re.compile(
    r"^(\s*[A-Za-z_]\w*)\s*\[\s*\d*\s*\]\s+(?=[A-Za-z_]\w*\s*\()",
    re.MULTILINE,
)


def _stack_slot_to_frame_offset(m: re.Match) -> str:
    """Rewrite ``stack0xNNN`` as an offset from ``__frame_base``."""
    took_address, raw = m.group(1), m.group(2)
    value = int(raw, 16)
    if value >= 1 << 63:  # two's-complement negative offset
        value -= 1 << 64
    sign = "-" if value < 0 else "+"
    expr = f"(__frame_base {sign} {abs(value)})"
    return expr if took_address else f"(*{expr})"


def _transform_c_syntax(code: str, transform) -> str:
    """Apply a text transform only to C syntax, not comments or literals."""
    output: List[str] = []
    syntax: List[str] = []

    def flush_syntax():
        if syntax:
            output.append(transform("".join(syntax)))
            syntax.clear()

    index = 0
    while index < len(code):
        if code.startswith("//", index):
            flush_syntax()
            end = code.find("\n", index)
            if end < 0:
                output.append(code[index:])
                break
            output.append(code[index : end + 1])
            index = end + 1
            continue

        if code.startswith("/*", index):
            flush_syntax()
            end = code.find("*/", index + 2)
            if end < 0:
                output.append(code[index:])
                break
            output.append(code[index : end + 2])
            index = end + 2
            continue

        if code[index] in {'"', "'"}:
            flush_syntax()
            quote = code[index]
            end = index + 1
            while end < len(code):
                if code[end] == "\\":
                    end += 2
                    continue
                end += 1
                if code[end - 1] == quote:
                    break
            output.append(code[index:end])
            index = end
            continue

        syntax.append(code[index])
        index += 1

    flush_syntax()
    return "".join(output)


def _masked_c_syntax(code: str) -> str:
    """Mask comments and literals while preserving source offsets."""
    masked = list(code)
    index = 0
    while index < len(code):
        if code.startswith("//", index):
            while index < len(code) and code[index] not in "\r\n":
                masked[index] = " "
                index += 1
            continue
        if code.startswith("/*", index):
            masked[index] = masked[index + 1] = " "
            index += 2
            while index < len(code) and not code.startswith("*/", index):
                if code[index] not in "\r\n":
                    masked[index] = " "
                index += 1
            if index >= len(code):
                return ""
            masked[index] = masked[index + 1] = " "
            index += 2
            continue
        if code[index] in {'"', "'"}:
            quote = code[index]
            masked[index] = " "
            index += 1
            while index < len(code) and code[index] != quote:
                if code[index] in "\r\n":
                    return ""
                if code[index] == "\\":
                    masked[index] = " "
                    index += 1
                    if index >= len(code):
                        return ""
                masked[index] = " "
                index += 1
            if index >= len(code):
                return ""
            masked[index] = " "
            index += 1
            continue
        index += 1
    return "".join(masked)


_DECLARATOR_SUFFIXES = {"__attribute__", "__declspec", "asm", "__asm__"}


def _matching_open_paren(text: str, close_paren: int) -> Optional[int]:
    depth = 1
    index = close_paren - 1
    while index >= 0:
        if text[index] == ")":
            depth += 1
        elif text[index] == "(":
            depth -= 1
            if depth == 0:
                return index
        index -= 1
    return None


def _declarator_name_span(header: str, offset: int) -> Optional[Tuple[int, int]]:
    """Find the function name in one masked top-level declaration header.

    The name is the *innermost* declarator identifier, not simply the one in
    front of the last parenthesis group. ``int (*factory(void))(int)`` defines
    ``factory``, whose own parameter list sits inside a parenthesized
    declarator while ``(int)`` describes the returned function pointer. So this
    narrows a window over the declarator — dropping trailing GNU attributes,
    dropping groups that follow a parenthesized declarator, and descending into
    that declarator — until an identifier sits directly in front of a group.
    """
    start, end = 0, len(header.rstrip())
    while start < end:
        if header[end - 1] != ")":
            return None
        open_paren = _matching_open_paren(header, end - 1)
        if open_paren is None or open_paren < start:
            return None

        if header[open_paren + 1 : end - 1].lstrip().startswith("*"):
            # Only a parenthesized declarator opens with a pointer star; a
            # parameter list always names a type first. Its name is inside.
            start, end = open_paren + 1, end - 1
            end = start + len(header[start:end].rstrip())
            continue

        preceding = header[start:open_paren]
        match = re.search(r"([A-Za-z_]\w*)\s*$", preceding)
        if match is not None and match.group(1) not in _DECLARATOR_SUFFIXES:
            return offset + start + match.start(1), offset + start + match.end(1)

        if match is not None:
            # A trailing attribute or asm label rather than the declarator.
            end = start + match.start(1)
        else:
            # A parameter or result group trailing a parenthesized declarator.
            end = open_paren
        end = start + len(header[start:end].rstrip())
    return None


def _function_definition_name_span(code: str) -> Optional[Tuple[int, int]]:
    """Locate the first real top-level function definition identifier."""
    masked = _masked_c_syntax(code)
    if not masked:
        return None

    depth = 0
    statement_start = 0
    for index, char in enumerate(masked):
        if char == "{":
            if depth == 0:
                span = _declarator_name_span(
                    masked[statement_start:index], statement_start
                )
                if span is not None:
                    return span
            depth += 1
        elif char == "}":
            if depth == 0:
                return None
            depth -= 1
            if depth == 0:
                statement_start = index + 1
        elif char == ";" and depth == 0:
            statement_start = index + 1
    return None


def canonicalize_function_definition(code: str, canonical_name: str) -> str:
    """Give one decompiled definition its address-backed canonical identity."""
    span = _function_definition_name_span(code)
    if span is None:
        return code
    return code[: span[0]] + canonical_name + code[span[1] :]


def filter_variable_renames(code: str, proposed: Dict[str, str]) -> Dict[str, str]:
    """Reject a proposed local rename set until it is collision-free.

    The fixed-point matters when one rejected mapping makes its old name live
    again. For example, if ``b -> int`` is rejected, ``a -> b`` must then be
    rejected too rather than merging ``a`` into the now-unrenamed ``b``.
    """
    existing = set(re.findall(r"\b[A-Za-z_]\w*\b", _masked_c_syntax(code)))
    safe = {
        old_name: new_name
        for old_name, new_name in proposed.items()
        if old_name in existing
        and old_name != new_name
        and re.fullmatch(r"[A-Za-z_]\w*", new_name)
        and new_name not in C_KEYWORDS
    }

    while safe:
        unrenamed = existing - set(safe)
        target_counts: Dict[str, int] = {}
        for new_name in safe.values():
            target_counts[new_name] = target_counts.get(new_name, 0) + 1
        filtered = {
            old_name: new_name
            for old_name, new_name in safe.items()
            if new_name not in unrenamed and target_counts[new_name] == 1
        }
        if filtered == safe:
            break
        safe = filtered
    return safe


def clean_decompiler_output(code: str, str_map: Dict[str, str] = None) -> str:
    """Clean up radare2 / Ghidra decompiler artifacts to produce cleaner C code.

    The goal is output that reads as close to hand-written C as possible so
    that SAST scanners and human reviewers can work with it directly.

    Args:
        code: Raw decompiler output.
        str_map: Optional ``{flag_name: literal}`` mapping used to resolve
            ``str.XXX`` references back to their true contents.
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
        # Remove only unambiguously inert self-assignments left by stack
        # modelling. Text patterns cannot distinguish bookkeeping pointer
        # operations from genuine memory accesses, so preserve those verbatim.
        if _SELF_ASSIGN_RE.match(line):
            continue

        # ── Symbol prefix cleanup ──────────────────────────────────────
        # sym.imp.printf → printf, _reloc.stdout → stdout, entry.fini0 → fini0

        # ── Address / hex annotations ──────────────────────────────────
        # Leading address annotations "0x00401234  code…"
        line = re.sub(r"^\s*0x[0-9a-fA-F]+\s+", "", line)
        # Trailing r2 address comments  ";  0x401234"
        line = re.sub(r"\s*;\s*0x[0-9a-fA-F]+\s*$", "", line)

        # ── Minor cosmetic fixes ───────────────────────────────────────
        cleaned.append(line)

    def clean_syntax(text: str) -> str:
        text = _STACK_SLOT_RE.sub(_stack_slot_to_frame_offset, text)
        text = _UNRESOLVED_FCN_RE.sub(
            lambda match: sanitize_c_identifier(match.group(0)), text
        )
        # Same array-return artifact as in the prototype, but on the definition
        # itself. Both have to agree, and neither parses as written.
        text = _ARRAY_RETURN_DEF_RE.sub(r"\1 *", text)
        text = _LOCAL_STATIC_RE.sub(r"\1_\2", text)
        # Apply generic symbol cleanup before string references. A resolved
        # string becomes a literal and must not pass through later transforms.
        text = R2_SYMBOL_RE.sub(lambda m: m.group(1) or m.group(2), text)
        text = re.sub(
            r"(?<![A-Za-z0-9])_?str\.([\w.]+)",
            lambda m: _str_ref_to_literal(m, str_map),
            text,
        )
        return text.replace(" + -", " - ")

    return _transform_c_syntax("\n".join(cleaned), clean_syntax)


def escape_c_string(value: str) -> str:
    """Escape a Python string so it is a valid C string-literal body."""
    out = []
    for index, ch in enumerate(value):
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\0":
            out.append("\\x00")
            if index + 1 < len(value) and value[index + 1] in "0123456789abcdefABCDEF":
                out.append('""')
        elif 32 <= ord(ch) < 127:
            out.append(ch)
        else:
            # Encode non-ASCII text as its UTF-8 bytes. C hex escapes consume
            # every following hex digit, so terminate the literal before an
            # adjacent hexadecimal character ("\\x01A" means byte 0x1a).
            encoded = ch.encode("utf-8")
            out.extend(f"\\x{byte:02x}" for byte in encoded)
            if index + 1 < len(value) and value[index + 1] in "0123456789abcdefABCDEF":
                out.append('""')
    return "".join(out)


# Byte width → C fixed-width type suffix, for the intrinsic definitions below.
_INT_WIDTHS = (1, 2, 4, 8)

INTRINSICS_HEADER_NAME = "decompiler_intrinsics.h"


def generate_intrinsics_header() -> str:
    """Emit declarations for the helper intrinsics Ghidra's decompiler uses.

    ``pdg`` output calls SBORROW4, CARRY8, CONCAT44 and friends, none of which
    exist in C.  Definitions preserve the real semantics rather than stubbing
    them out, so control flow through these conditions stays faithful.
    """
    lines = [
        "#ifndef DECOMPILER_INTRINSICS_H",
        "#define DECOMPILER_INTRINSICS_H",
        "",
        "#include <stdint.h>",
        "#include <stdbool.h>",
        "",
        "/* Helper operations emitted by the Ghidra decompiler (radare2 'pdg'). */",
        "",
        "/* Stack-pointer pseudo-register; Ghidra renders it as a dereference of a",
        "   small absolute address (*0x20), which is not representable in C. */",
        "extern unsigned char *__frame_base;",
        "",
        "/* Runtime symbols referenced by the glibc init/fini stubs that appear in",
        "   essentially every dynamically linked ELF. */",
        "extern void *__dso_handle;",
        "extern void __gmon_start__(void);",
        "extern void _ITM_deregisterTMCloneTable(void);",
        "extern void _ITM_registerTMCloneTable(void);",
        "extern int __cxa_finalize(void *d);",
        "extern void __stack_chk_fail(void);",
        "",
    ]

    lines.append("/* Signed overflow of a - b */")
    for n in _INT_WIDTHS:
        t = f"int{n * 8}_t"
        lines.append(
            f"#define SBORROW{n}(a, b) "
            f"((( ({t})(a) ^ ({t})(b) ) & ( ({t})(a) ^ ({t})(({t})(a) - ({t})(b)) )) < 0)"
        )
    lines.append("")

    lines.append("/* Unsigned carry out of a + b */")
    for n in _INT_WIDTHS:
        u = f"uint{n * 8}_t"
        lines.append(f"#define CARRY{n}(a, b) (({u})(({u})(a) + ({u})(b)) < ({u})(a))")
    lines.append("")

    lines.append("/* Signed overflow of a + b */")
    for n in _INT_WIDTHS:
        t = f"int{n * 8}_t"
        lines.append(
            f"#define SCARRY{n}(a, b) "
            f"((( ({t})(a) ^ ({t})(({t})(a) + ({t})(b)) ) & "
            f"( ({t})(b) ^ ({t})(({t})(a) + ({t})(b)) )) < 0)"
        )
    lines.append("")

    lines.append("/* Concatenate a high and low part into a wider value */")
    for hi in _INT_WIDTHS:
        for lo in _INT_WIDTHS:
            total = hi + lo
            if total not in _INT_WIDTHS:
                continue
            wide = f"uint{total * 8}_t"
            lines.append(
                f"#define CONCAT{hi}{lo}(hi, lo) "
                f"((({wide})(uint{hi * 8}_t)(hi) << {lo * 8}) | "
                f"({wide})(uint{lo * 8}_t)(lo))"
            )
    lines.append("")

    lines.append("/* Extract 'n' bytes from a wider value at a byte offset */")
    for src in _INT_WIDTHS:
        for dst in _INT_WIDTHS:
            if dst >= src:
                continue
            lines.append(
                f"#define SUB{src}{dst}(v, off) "
                f"((uint{dst * 8}_t)((uint{src * 8}_t)(v) >> ((off) * 8)))"
            )
    lines.append("")

    lines.append("/* Zero- and sign-extension */")
    for src in _INT_WIDTHS:
        for dst in _INT_WIDTHS:
            if dst <= src:
                continue
            lines.append(
                f"#define ZEXT{src}{dst}(v) ((uint{dst * 8}_t)(uint{src * 8}_t)(v))"
            )
            lines.append(
                f"#define SEXT{src}{dst}(v) ((int{dst * 8}_t)(int{src * 8}_t)(v))"
            )
    lines.append("")

    lines.extend(
        [
            "/* Population count */",
            "static inline int POPCOUNT(uint64_t v)",
            "{",
            "    int n = 0;",
            "    while (v) { n += (int)(v & 1u); v >>= 1; }",
            "    return n;",
            "}",
            "",
            "#endif /* DECOMPILER_INTRINSICS_H */",
            "",
        ]
    )
    return "\n".join(lines)


def _str_ref_to_literal(m: re.Match, str_map: Dict[str, str] = None) -> str:
    """Convert a ``str.XXX`` reference into a C string literal.

    Radare2's flag name is a lossy encoding of the string: spaces and
    punctuation collapse to underscores and apostrophes are dropped entirely,
    so ``str.Torment__Beacon_of_Twilights_End`` cannot be reversed back into
    "Torment, Beacon of Twilight's End".  When a flag→content map is available
    we look the real string up; guessing from the name is the last resort.

    This matters beyond readability: format strings and URL paths are exactly
    what a SAST scanner keys on to identify sources and sinks.
    """
    raw = m.group(1)
    if str_map:
        literal = str_map.get(f"str.{raw}")
        if literal is not None:
            return f'"{escape_c_string(literal)}"'

    # Unresolvable.  Deliberately do NOT approximate the content from the flag
    # name: a plausible-but-wrong literal is worse than an obvious gap, because
    # a SAST scanner reads these values as real data.  Emit a reference to the
    # string object instead and let the missing declaration surface it.
    logging.getLogger(__name__).warning(
        f"Unresolved string reference str.{raw}; emitting a symbol reference "
        f"rather than guessing its contents"
    )
    return f"str_{sanitize_c_identifier(raw, fallback='unresolved')}"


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

    @classmethod
    def allocate_global_identifiers(
        cls,
        strings: List[Dict],
        data_objects: List[Dict],
        reserved: Iterable[str] = (),
    ) -> Dict[str, str]:
        """Allocate globals and return unambiguous object-reference aliases."""
        used = set(reserved)
        alias_targets: Dict[str, Set[str]] = {}

        for index, item in enumerate(strings or []):
            value = item.get("string", "")
            if not isinstance(value, str) or len(value) < 2:
                continue
            c_name = cls._make_string_varname(value, index, used)
            item["c_name"] = c_name

        for item in data_objects or []:
            base = sanitize_c_identifier(item.get("name", ""), fallback="data")
            c_name = base
            counter = 2
            while c_name in used:
                c_name = f"{base}_{counter}"
                counter += 1
            used.add(c_name)
            item["c_name"] = c_name
            original = item.get("original_name", item.get("name", ""))
            for alias in (
                original,
                strip_symbol_version(strip_r2_prefix(str(original))),
                item.get("name", ""),
                sanitize_c_identifier(str(original), fallback="data"),
                c_name,
            ):
                if alias:
                    alias_targets.setdefault(str(alias), set()).add(c_name)

        # Duplicate raw object names cannot be assigned correctly from text
        # alone. Do not invent a target; keep those references visible to the
        # compiler while declarations themselves remain collision-free.
        return {
            alias: next(iter(targets))
            for alias, targets in alias_targets.items()
            if len(targets) == 1
        }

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

        def function_order(name: str) -> Tuple[int, str]:
            raw_address = decompiled.get(name, {}).get("address", "")
            try:
                address = int(str(raw_address), 0)
            except (TypeError, ValueError):
                address = 1 << 128
            return address, name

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

        for func_name in sorted(all_funcs, key=function_order):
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
                for neighbor in sorted(adj.get(current, set()), key=function_order):
                    if neighbor not in visited:
                        queue.append(neighbor)
            components.append(component)

        # Build file groups
        groups: Dict[str, List[str]] = {}

        # Check if main exists
        main_funcs = [
            name
            for name in sorted(all_funcs, key=function_order)
            if strip_r2_prefix(name).lower() == "main"
            or rename_map.function_renames.get(name, "").lower() == "main"
        ]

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
            remaining.sort(key=function_order)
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
                    file_stem = re.sub(r"[^a-zA-Z0-9_]", "_", prominent)
                    filename = f"{file_stem}.c"
                    while filename in groups:
                        filename = f"module_{module_idx}.c"
                        module_idx += 1
                    groups[filename] = comp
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

        if single_file:
            source_files = ["reconstructed.c"]
        else:
            source_files = [f"src/{filename}" for filename in groups]
            if strings or data_objects:
                source_files.insert(0, "src/globals.c")
        self._write_build_files(source_files)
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

        # Sits next to the types header so the relative #include resolves.
        with open(
            os.path.join(self.output_dir, INTRINSICS_HEADER_NAME), "w", encoding="utf-8"
        ) as f:
            f.write(generate_intrinsics_header())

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
            include_types=False,
        )
        with open(header_path, "w", encoding="utf-8") as f:
            f.write(types_content)
            f.write("\n")
            f.write(header_content)

        source_lines = [
            f"/* Reconstructed from: {sanitize_comment_text(self.binary_info.get('file_name', 'unknown'))} */",
            f"/* Architecture: {sanitize_comment_text(self.binary_info.get('architecture', 'unknown'))} */",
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
            source_lines.append(
                f"/* Original: {sanitize_comment_text(func_name)} @ "
                f"{sanitize_comment_text(original_addr)} */"
            )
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

        # Write decompiler_intrinsics.h (SBORROW4, CONCAT44, __frame_base, …)
        with open(
            os.path.join(include_dir, INTRINSICS_HEADER_NAME), "w", encoding="utf-8"
        ) as f:
            f.write(generate_intrinsics_header())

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
                f"/* Reconstructed from: {sanitize_comment_text(self.binary_info.get('file_name', 'unknown'))} */",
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
                f"/* Reconstructed from: {sanitize_comment_text(self.binary_info.get('file_name', 'unknown'))} */",
                f"/* Architecture: {sanitize_comment_text(self.binary_info.get('architecture', 'unknown'))} */",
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
                source_lines.append(
                    f"/* Original: {sanitize_comment_text(func_name)} @ "
                    f"{sanitize_comment_text(original_addr)} */"
                )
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
        include_types: bool = True,
    ) -> str:
        """Generate a header file with function prototypes."""
        signatures = signatures or {}
        guard_stem = sanitize_c_identifier(
            self.binary_info.get("file_name", "binary"), fallback="binary"
        ).upper()
        guard = f"CLAWMARK_{guard_stem}_FUNCTIONS_H"

        lines = [
            f"#ifndef {guard}",
            f"#define {guard}",
            "",
        ]
        if include_types:
            lines.extend(['#include "types.h"', ""])
        lines.extend(
            [
                f"/* Reconstructed function prototypes for: {sanitize_comment_text(self.binary_info.get('file_name', 'unknown'))} */",
                "",
            ]
        )

        for func_name in sorted(decompiled.keys()):
            data = decompiled[func_name]
            # Never fall through to the raw radare2 name: "sym._init" and
            # "entry.fini0" contain dots and are not legal C identifiers.
            renamed = rename_map.function_renames.get(
                func_name
            ) or rename_map.default_function_name(func_name)
            address = data.get("address", "unknown")

            # The definition is the source of truth: whatever is emitted into
            # the .c file is what the prototype has to agree with.  radare2's
            # recovered signature is often richer (it recovers argument types
            # the decompiler dropped) but it can disagree with the definition,
            # and a conflicting declaration helps nobody — so it is only used
            # when the definition yields nothing parseable.
            body = data.get("renamed_code", data.get("code", ""))
            proto = self._extract_prototype(body, renamed)
            if proto == f"void {renamed}(void)":
                r2_sig = signatures.get(func_name, "")
                if r2_sig:
                    proto = self._apply_rename_to_signature(r2_sig, renamed)
            lines.append(f"/* {address} */ {proto};")

        lines.extend(["", f"#endif /* {guard} */", ""])
        return "\n".join(lines)

    @staticmethod
    def _apply_rename_to_signature(sig: str, display_name: str) -> str:
        """Replace the function name inside a radare2 signature with the renamed version."""
        # radare2's 'afs' emits a trailing semicolon and a space before the
        # parameter list: "int main (int argc, char **argv, char **envp);".
        # The pattern is anchored on ')', so the semicolon has to come off first
        # or every signature silently degrades to "void name(void)" — throwing
        # away the parameter types that taint tracking starts from.
        sig = sig.strip().rstrip(";").strip()
        # Signature looks like "int fcn.00001234(int arg1, char *arg2)"
        m = re.match(r"^([\w][\w\s\*]*?)\s+[\w.]+\s*(\(.*\))$", sig)
        if m:
            params = re.sub(r"\bsym\.|\bfcn\.", "", m.group(2))
            params = _drop_redundant_signedness(params)
            return f"{m.group(1).strip()} {display_name}{params}"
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

        # Helper operations the decompiler emits (SBORROW4, CONCAT44, …)
        lines.append("")
        lines.append(f'#include "{INTRINSICS_HEADER_NAME}"')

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
                "typedef unsigned char      undefined1;",
                "typedef unsigned short     undefined2;",
                "typedef unsigned int       undefined4;",
                "typedef unsigned long long undefined8;",
                "typedef unsigned short     ushort;",
                # Deliberately no uint1/uint4/int1/int4 here: the aliases above
                # already use the 8/16/32/64 bit-width spelling, and adding a
                # byte-width spelling of the same names would be a conflicting
                # typedef.
                # Ghidra names float types by width, not by C name.
                "typedef float              float4;",
                "typedef double             float8;",
                "typedef long double        float10;",
                "",
            ]
        )

        # ── #define macros inferred by AI ──────────────────────────────
        defined_names: Set[str] = set()
        if ai_defines:
            lines.append("/* Constants inferred during reconstruction */")
            for d in ai_defines:
                m = re.match(r"^#define\s+([A-Za-z_]\w*)", d)
                if m:
                    # Functions are rewritten independently, so two of them can
                    # name the same constant with different values. Emitting
                    # both is a redefinition; the first one wins.
                    if m.group(1) in defined_names:
                        self.logger.debug(f"Dropping duplicate #define {m.group(1)}")
                        continue
                    defined_names.add(m.group(1))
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
                # A model asked separately for constants and for types will
                # sometimes express the same constant both ways -- as
                # "#define GEAR_COUNT 255" and as "enum { GEAR_COUNT = 255 }".
                # The macro rewrites the enumerator and the enum fails to parse,
                # so the macro wins and the duplicate is dropped.
                collisions = {
                    name
                    for name in re.findall(r"\b[A-Za-z_]\w*\b", typedef)
                    if name in defined_names
                }
                if collisions:
                    self.logger.debug(
                        f"Dropping recovered type redefining "
                        f"{', '.join(sorted(collisions))} (already a #define)"
                    )
                    continue
                lines.append(typedef)
                if not typedef.endswith(";"):
                    lines.append(";")
                lines.append("")

        # ── Extern declarations for imported functions ─────────────────
        # Anything covered by a standard header is already declared correctly by
        # the #include above.  Re-declaring it as "extern void printf();" is a
        # hard compile error (conflicting types) and, worse, throws away the
        # signatures of exactly the functions a taint engine treats as sinks.
        import_names_seen: Set[str] = set()
        import_decls = []
        for imp in imports:
            bare = RenameMap._strip_import_prefix(imp.get("name", ""))
            if not bare or bare in import_names_seen:
                continue
            import_names_seen.add(bare)
            if bare in IMPORT_TO_HEADER or bare in RUNTIME_DECLARED:
                continue
            if not re.fullmatch(r"[A-Za-z_]\w*", bare):
                continue
            # Unprototyped declaration: usable by callers passing any arguments,
            # and it does not contradict a real declaration if one turns up.
            import_decls.append(f"extern int {bare}();")

        if import_decls:
            lines.append("/* Imported functions with no standard-header declaration */")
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
                safe_name = s.get("c_name") or self._make_string_varname(
                    value, i, seen_names
                )
                seen_names.add(safe_name)
                lines.append(f"extern const char {safe_name}[];")
            lines.append("")

        # Extern declarations for data objects
        if data_objects:
            for obj in data_objects:
                name = obj.get("name", "")
                size = obj.get("size", 0)
                if not name or size <= 0:
                    continue
                c_name = obj.get("c_name") or sanitize_c_identifier(
                    name, fallback="data"
                )
                qualifier = data_object_qualifier(obj.get("section", ""))
                lines.append(f"extern {qualifier}uint8_t {c_name}[];")
            lines.append("")

        lines.extend(["#endif /* GLOBALS_H */", ""])
        return "\n".join(lines)

    @staticmethod
    def _extract_prototype(code: str, display_name: str) -> str:
        """Derive a prototype from the function's own definition.

        Read from the definition rather than guessed: a prototype that
        disagrees with the definition it describes is a conflicting
        declaration, which is worse than having no prototype at all.  Only the
        text before the opening brace is considered, so a call inside the body
        can never be mistaken for the signature.
        """
        head = code.split("{", 1)[0]
        head = re.sub(r"/\*.*?\*/", " ", head, flags=re.DOTALL)
        head = " ".join(
            line
            for line in head.splitlines()
            # Drop comments and preprocessor directives. A rewritten function
            # often opens with the #define it introduced; folded into the
            # signature that yields "#define X "..." void f(char *p)", which
            # does not parse.
            if line.strip()
            and not line.strip().startswith("//")
            and not line.lstrip().startswith("#")
        )
        head = " ".join(head.split())
        # Anything before the signature that is a complete statement is not part
        # of it. A rewritten function often opens with a block of extern
        # forward declarations; folded in, those become part of the "prototype"
        # and then conflict with the real definitions they duplicate. A C
        # function signature never contains a semicolon, so the tail is it.
        head = head.rsplit(";", 1)[-1]

        m = re.match(r"^(.*?)\b[A-Za-z_]\w*\s*(\(.*\))$", head)
        if m and m.group(1).strip():
            return_type = _ARRAY_RETURN_RE.sub(r"\1 *", m.group(1)).strip()
            return f"{return_type} {display_name}{m.group(2)}"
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
        base = safe
        counter = index
        while safe in seen:
            safe = f"{base}_{counter}"
            counter += 1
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

            safe_name = s.get("c_name") or ProjectWriter._make_string_varname(
                value, i, seen_names
            )
            seen_names.add(safe_name)

            # Escape the string value for C
            c_escaped = escape_c_string(value)

            lines.append(
                f"/* {hex(addr)} [{sanitize_comment_text(section)}] len={length} */"
            )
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

            c_name = obj.get("c_name") or sanitize_c_identifier(name, fallback="data")
            # Must match the qualifier used for the extern in globals.h.
            qualifier = data_object_qualifier(section)

            lines.append(
                f"/* {sanitize_comment_text(addr)} "
                f"[{sanitize_comment_text(section)}] size={size} */"
            )

            if not hex_bytes:
                lines.append(f"{qualifier}uint8_t {c_name}[{size}]; /* no data read */")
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
                lines.append(f"{qualifier}uint8_t {c_name}[{size}]; /* empty */")
                lines.append("")
                continue

            # Format as a C byte array, 16 bytes per line
            lines.append(f"{qualifier}uint8_t {c_name}[{len(byte_values)}] = {{")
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
                        lines.append(
                            f'/* Possible string: "{sanitize_comment_text(printable)}" */'
                        )
            except (ValueError, UnicodeDecodeError):
                pass

            lines.append("")

        return lines

    def _write_build_files(
        self,
        source_files: List[str],
    ):
        """Write Makefile and CMakeLists.txt that look like a real C project.

        The build files list every source file so SAST scanners that rely on
        build-system discovery (CodeQL, Coverity, Semgrep) will pick them up.
        """
        binary_name = sanitize_c_identifier(
            os.path.splitext(self.binary_info.get("file_name", "binary"))[0],
            fallback="binary",
        )

        # ── Makefile ───────────────────────────────────────────────────
        file_name = self.binary_info.get("file_name", "")
        is_shared = (
            any(file_name.endswith(ext) for ext in (".so", ".dll", ".dylib"))
            or ".so." in file_name
        )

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
        is_shared = (
            any(file_name.endswith(ext) for ext in (".so", ".dll", ".dylib"))
            or ".so." in file_name
        )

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


@dataclass(frozen=True)
class RewriteOutcome:
    """What the AI rewrite pass actually managed to do.

    The counts are not bookkeeping: when the LLM provider is unreachable,
    ``rewrite_function`` returns None for every function and the pipeline would
    otherwise emit raw decompiler output and report success. Callers feeding a
    SAST scanner need to be able to tell that apart from a real rewrite.
    """

    defines: Tuple[str, ...]
    structs: Tuple[str, ...]
    attempted: int
    succeeded: int

    @property
    def failed(self) -> int:
        return self.attempted - self.succeeded

    @property
    def mostly_failed(self) -> bool:
        """True when less than half the functions were rewritten."""
        return self.attempted > 0 and self.succeeded * 2 < self.attempted


class Reconstructor:
    """Orchestrates the full binary reconstruction pipeline."""

    def __init__(self, radare: RadareAnalyzer, ai_analyzer: Optional[AIAnalyzer]):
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
        min_function_size: int = DEFAULT_MIN_FUNCTION_SIZE,
        require_rewrite: bool = False,
        require_parseable: bool = False,
    ) -> bool:
        """Run the full reconstruction pipeline.

        Args:
            require_rewrite: Fail instead of emitting raw decompiler output when
                the AI rewrite pass largely fails (typically a provider outage).
            require_parseable: Fail when any emitted source file does not parse.
                Off by default because decompiled code is rarely perfect and a
                partially-parseable project still yields useful scan results.

        Returns True on success, False on failure.
        """
        try:
            file_path = os.path.abspath(file_path)
            output_dir = os.path.abspath(output_dir)

            if not os.path.isfile(file_path):
                self.logger.error(f"File not found: {file_path}")
                return False
            if self.ai is None and (not no_rename or not no_rewrite):
                self.logger.error(
                    "AI analyzer is required unless both --no-rename and "
                    "--no-rewrite are set"
                )
                return False

            # Handle output directory
            if os.path.exists(output_dir):
                if not force:
                    print(
                        f"{Fore.RED}Output directory already exists: {output_dir}\n"
                        f"Use --force to overwrite.{Style.RESET_ALL}"
                    )
                    return False
                unsafe_reason = _unsafe_force_output_reason(file_path, output_dir)
                if unsafe_reason:
                    print(
                        f"{Fore.RED}Refusing to overwrite {output_dir}: "
                        f"{unsafe_reason}.{Style.RESET_ALL}"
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
                return False

            imports = self.radare.get_imports()
            import_names = [imp.get("name", "") for imp in imports]
            exports = self.radare.get_exports()
            strings = self.radare.get_strings()
            data_symbols = self.radare.get_data_symbols()
            sections = self.radare.get_sections()
            relocations = self.radare.get_relocations()
            detected_types = self.radare.get_detected_types()
            # Flag name → real string content, so str.XXX references in the
            # decompiled code resolve to their true literals rather than a
            # lossy guess reconstructed from the flag name.
            str_map = self.radare.get_string_flag_map()

            print(
                f"  Found {len(functions)} functions, {len(imports)} imports, "
                f"{len(exports)} exports, {len(relocations)} relocations"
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
            # Skips are recorded with a reason rather than counted: they are
            # gaps in what the scanner will ever see, so they belong in the
            # manifest where someone reading a scan result can find them.
            skipped: List[manifest.SkippedFunction] = []

            def skip(name: str, address: str, size: int, reason: str):
                skipped.append(
                    manifest.SkippedFunction(
                        name=name, address=address, size=size, reason=reason
                    )
                )

            for func in tqdm(functions, desc="Decompiling", unit="func"):
                name = func.get("name", "")
                original_name = func.get("original_name", name)
                address = func.get("address", "")
                size = func.get("size", 0)

                # Skip import trampolines and tiny thunks
                if any(
                    original_name.startswith(p) for p in ("sym.imp.", "imp.", "reloc.")
                ):
                    skip(original_name, address, size, "import trampoline")
                    continue
                # Skip C-runtime boilerplate: it cannot hold an application
                # vulnerability, it decompiles badly, and rewriting it costs an
                # LLM call per function for nothing.
                if strip_r2_prefix(original_name) in CRT_FUNCTIONS:
                    skip(original_name, address, size, "C-runtime boilerplate")
                    continue
                if size < min_function_size:
                    skip(
                        original_name,
                        address,
                        size,
                        f"smaller than {min_function_size} bytes",
                    )
                    continue
                if size > max_function_size:
                    skip(
                        original_name,
                        address,
                        size,
                        f"larger than {max_function_size} bytes",
                    )
                    continue

                code = self.radare.decompile_function(address, decompiler)
                if not code or len(code.strip()) < 10:
                    skip(original_name, address, size, "decompiler produced no output")
                    continue

                # Clean decompiler artifacts
                code = clean_decompiler_output(code, str_map=str_map)

                decompiled[name] = {
                    "code": code,
                    "address": address,
                    "size": size,
                    "info": func,
                }

            print(f"  Decompiled {len(decompiled)} functions (skipped {len(skipped)})")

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
                binary_info,
                imports,
                exports,
                strings,
                func_names,
            )

            # ── Step 6: AI renaming ────────────────────────────────────
            rename_map = RenameMap()
            rename_map.set_imports(import_names)
            rename_map.reserve_identifiers(BUILTIN_TYPE_NAMES)
            rename_map.reserve_function_names(decompiled, functions)

            # Built-in aliases, imports, functions, strings, and data objects
            # share C's ordinary identifier namespace. Recovered functions get
            # stable identities first; global references are then rewritten to
            # whatever collision-free names the allocator chose.
            data_objects = self._extract_data_objects(data_symbols, sections)
            global_renames = ProjectWriter.allocate_global_identifiers(
                strings,
                data_objects,
                reserved=rename_map.reserved_identifiers,
            )
            rename_map.add_global_renames(global_renames)
            rename_map.reserve_identifiers(
                item.get("c_name", "") for item in [*strings, *data_objects]
            )

            # Give every definition its unique address-backed identity before
            # global substitution. Duplicate raw symbols can no longer collapse
            # into one emitted function while the manifest claims two.
            for func_name, data in decompiled.items():
                data["code"] = canonicalize_function_definition(
                    data["code"], rename_map.default_function_name(func_name)
                )

            self._resolve_ambiguous_call_sites(
                decompiled, call_graph, functions, rename_map
            )

            if not no_rename:
                self._do_function_renaming(decompiled, rename_map, context=context)
                self._do_variable_renaming(decompiled, rename_map, context=context)
            else:
                print(
                    f"{Fore.YELLOW}Skipping AI renaming (--no-rename){Style.RESET_ALL}"
                )

            # Invariant: every decompiled function has a rename entry holding a
            # legal C identifier.  Functions the AI declined to rename (imports,
            # runtime stubs on _SKIP_FUNCTIONS) would otherwise keep their raw
            # radare2 name — "sym._init", "entry.fini0" — and a dot is not valid
            # in a C identifier.  Backfilling here means headers, definitions,
            # and call sites all agree via the single apply_function_renames path.
            self._backfill_renames(decompiled, rename_map)

            # ── Step 7: Apply all renames and produce final code ───────
            for func_name, data in decompiled.items():
                code = data["code"]
                code = rename_map.apply_global_renames(code)
                code = rename_map.apply_function_renames(code)
                code = rename_map.apply_variable_renames(code, func_name)
                data["renamed_code"] = code

            # ── Step 7.5: AI code rewrite ──────────────────────────────
            rewrite = RewriteOutcome((), (), attempted=0, succeeded=0)
            if not no_rewrite:
                rewrite = self._do_code_rewrite(decompiled, rename_map, context)
                # Raw decompiler output is not something to hand a SAST scanner
                # without saying so. A provider outage makes every call return
                # None, and the old behaviour was to write the unrewritten code
                # and exit 0.
                if rewrite.mostly_failed:
                    print(
                        f"{Fore.RED}AI rewrite failed for {rewrite.failed} of "
                        f"{rewrite.attempted} functions. The output is largely raw "
                        f"decompiler text.{Style.RESET_ALL}"
                    )
                    if require_rewrite:
                        print(
                            f"{Fore.RED}Aborting: scanning requires a working rewrite "
                            f"pass, and uploading raw decompiler output would waste "
                            f"the scan. Check AI_PROVIDER / AI_API_KEY / AI_BASE_URL "
                            f"in .env. To produce raw output deliberately, use "
                            f"'reconstruct --no-rewrite' instead.{Style.RESET_ALL}"
                        )
                        return False
            else:
                print(
                    f"{Fore.YELLOW}Skipping AI rewrite (--no-rewrite){Style.RESET_ALL}"
                )
            ai_defines = list(rewrite.defines)
            ai_structs = list(rewrite.structs)

            # ── Step 7.6: AI type inference ────────────────────────────
            if not no_rewrite:
                ai_types = self._do_type_inference(decompiled, context)
            else:
                ai_types = []

            # Merge AI-inferred types with radare2-detected types.  Deduped by
            # the type each one defines, not by exact text: every function is
            # rewritten independently, so the same struct comes back repeatedly
            # with cosmetic differences that defeat string equality.
            occupied_identifiers = rename_map.reserved_identifiers | set(
                rename_map.function_renames.values()
            )
            all_types = dedupe_type_definitions(
                list(detected_types) + ai_structs + ai_types,
                occupied_identifiers,
            )
            recovered_type_names = {
                name
                for definition in all_types
                for name in type_definition_names(definition)
                if " " not in name
            }
            ai_defines = filter_macro_definitions(
                ai_defines, occupied_identifiers | recovered_type_names
            )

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

            # ── Step 10: Validate that the emitted C actually parses ───
            report = self._validate_output(output_dir, binary_info)

            # ── Step 11: Write the provenance manifest ─────────────────
            self._write_manifest(
                output_dir=output_dir,
                file_path=file_path,
                binary_info=binary_info,
                decompiled=decompiled,
                skipped=skipped,
                groups=groups,
                rename_map=rename_map,
                single_file=single_file,
                no_rename=no_rename,
                no_rewrite=no_rewrite,
                rewrite=rewrite,
                report=report,
            )

            # A strict scan is a validation gate, not merely a request to try
            # validation. An unavailable compiler means parseability is unknown
            # and must fail just as a confirmed parse error does.
            if require_parseable:
                if report is None:
                    print(
                        f"{Fore.RED}Aborting: --strict requires a C compiler, but "
                        f"the output could not be validated.{Style.RESET_ALL}"
                    )
                    return False
                if not report.is_parseable:
                    print(
                        f"{Fore.RED}Aborting: {len(report.parse_errors)} parse error(s) "
                        f"remain and --strict was given. A scanner would silently skip "
                        f"the affected files.{Style.RESET_ALL}"
                    )
                    return False

            # ── Step 12: Summary ───────────────────────────────────────
            # C headers/sources plus CMakeLists and Makefile. The manifest and
            # validation report are provenance artifacts, not build inputs.
            has_globals = bool(strings or data_objects)
            if single_file:
                # reconstructed.{c,h} + intrinsics header + two build files
                file_count = 5
            else:
                # grouped sources + three headers + two build files
                file_count = len(groups) + 5
                if has_globals:
                    file_count += 2  # globals.h + globals.c
            renamed_count = len(rename_map.ai_function_renames)

            print(f"\n{Fore.GREEN}Reconstruction complete!{Style.RESET_ALL}")
            print(f"  Output: {output_dir}")
            print(f"  Functions decompiled: {len(decompiled)}")
            print(f"  Functions renamed by AI: {renamed_count}")
            if not no_rewrite:
                print(f"  Functions rewritten by AI: {rewrite.succeeded}")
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
                    rename_map.add_function_rename(
                        old_name, new_name, renamed_by_ai=True
                    )
            except Exception as e:
                self.logger.warning(f"Function rename batch failed: {e}")

        rename_map.resolve_conflicts()
        print(f"  Renamed {len(rename_map.function_renames)} functions")

    def _write_manifest(
        self,
        output_dir: str,
        file_path: str,
        binary_info: Dict,
        decompiled: Dict[str, Dict],
        skipped: List[manifest.SkippedFunction],
        groups: Dict[str, List[str]],
        rename_map: RenameMap,
        single_file: bool,
        no_rename: bool,
        no_rewrite: bool,
        rewrite: RewriteOutcome,
        report: Optional[validator.ValidationReport],
    ):
        """Record how each emitted symbol maps back to the binary."""
        if single_file:
            source_index = dict.fromkeys(decompiled, "reconstructed.c")
        else:
            source_index = manifest.build_source_file_index(groups, "src")

        # A function counts as AI-renamed only if the model actually chose the
        # name; the backfill pass assigns mechanically sanitized names to the
        # rest, and conflating the two would misrepresent the output.
        functions = [
            manifest.ReconstructedFunction(
                emitted_name=rename_map.function_renames.get(
                    name, rename_map.default_function_name(name)
                ),
                original_name=data.get("info", {}).get("original_name", name),
                address=data.get("address", "unknown"),
                size=data.get("size", 0),
                source_file=source_index.get(name, "unknown"),
                renamed_by_ai=name in rename_map.ai_function_renames,
                # Recorded by the rewrite pass itself.  Testing for
                # "renamed_code" would report every function as rewritten:
                # that key is set unconditionally when renames are applied,
                # so the manifest claimed a rewrite even for functions the
                # rewrite pass never looked at.
                rewritten_by_ai=bool(data.get("was_rewritten")),
            )
            for name, data in sorted(decompiled.items())
        ]

        validation = None
        if report is not None:
            validation = manifest.ValidationSummary(
                compiler=report.compiler,
                files_checked=report.files_checked,
                parse_errors=len(report.parse_errors),
                type_errors=len(report.type_errors),
                is_parseable=report.is_parseable,
            )

        record = manifest.ReconstructionManifest(
            binary=manifest.BinaryProvenance(
                file_name=binary_info.get("file_name", "unknown"),
                file_path=file_path,
                sha256=binary_info.get("file_hash", ""),
                architecture=binary_info.get("architecture", "unknown"),
                format=binary_info.get("format", "unknown"),
                entry_point=binary_info.get("entry_point"),
            ),
            decompiler=self.radare.active_decompiler,
            ai_model=None if (no_rename and no_rewrite) else self.ai.model_name,
            ai_renaming_enabled=not no_rename,
            ai_rewrite_enabled=not no_rewrite,
            functions=functions,
            skipped_functions=list(skipped),
            validation=validation,
        )
        record.write(output_dir)
        print(
            f"  Wrote {manifest.MANIFEST_FILENAME} ({len(functions)} functions mapped)"
        )

    def _validate_output(
        self, output_dir: str, binary_info: Dict
    ) -> Optional[validator.ValidationReport]:
        """Syntax-check the emitted project and write RECONSTRUCTION_REPORT.md.

        Returns None when no compiler is available to check with — the caller
        must not mistake that for a clean result.
        """
        binary_name = binary_info.get("file_name", "unknown")
        try:
            report = validator.validate_project(output_dir)
        except validator.CompilerNotFound as e:
            print(f"{Fore.YELLOW}Skipping validation: {e}{Style.RESET_ALL}")
            return None

        with open(
            os.path.join(output_dir, "RECONSTRUCTION_REPORT.md"), "w", encoding="utf-8"
        ) as f:
            f.write(validator.render_report(report, binary_name))

        if report.is_parseable:
            print(
                f"{Fore.GREEN}All {report.files_checked} source files parse"
                f"{Style.RESET_ALL}"
                + (
                    f" ({len(report.type_errors)} type errors, which do not block"
                    f" analysis)"
                    if report.type_errors
                    else ""
                )
            )
        else:
            print(
                f"{Fore.RED}{len(report.parse_errors)} parse error(s) across "
                f"{len(report.files_with_parse_errors)} file(s); a scanner will "
                f"skip those files. See RECONSTRUCTION_REPORT.md{Style.RESET_ALL}"
            )
        return report

    @staticmethod
    def _backfill_renames(decompiled: Dict[str, Dict], rename_map: RenameMap):
        """Ensure every decompiled function maps to a legal C identifier.

        The AI renaming pass deliberately skips imports and runtime stubs, and
        it is skipped entirely under ``--no-rename``.  Those functions still
        need their radare2 namespace prefix removed before they can appear in
        C source, so give them a mechanically sanitized name.
        """
        added = 0
        for func_name in decompiled:
            if func_name in rename_map.function_renames:
                continue
            rename_map.add_function_rename(
                func_name, rename_map.default_function_name(func_name)
            )
            added += 1

        if added:
            rename_map.resolve_conflicts()

    @staticmethod
    def _resolve_ambiguous_call_sites(
        decompiled: Dict[str, Dict],
        call_graph: Dict[str, List[str]],
        functions: Iterable[Dict],
        rename_map: RenameMap,
    ):
        """Resolve a duplicate textual call only when its address is known.

        Decompiler text contains names, while the radare2 call graph contains
        destination addresses normalized to unique function identities. If a
        caller reaches exactly one owner of an ambiguous alias, rewrite that
        alias to the destination's canonical name. If it reaches zero or more
        than one, leave the text unresolved rather than binding it to whichever
        duplicate happened to be emitted first.
        """
        alias_owners: Dict[str, Set[str]] = {}
        for item in functions:
            if not isinstance(item, dict):
                continue
            name = item.get("name")
            original = item.get("original_name", name)
            if not isinstance(name, str) or not isinstance(original, str):
                continue
            for alias in (
                original,
                strip_r2_prefix(original),
                sanitize_c_identifier(original),
            ):
                if alias:
                    alias_owners.setdefault(alias, set()).add(name)

        ambiguous = {
            alias: owners for alias, owners in alias_owners.items() if len(owners) > 1
        }
        if not ambiguous:
            return

        for caller, data in decompiled.items():
            called = set(call_graph.get(caller, []))
            replacements: Dict[str, str] = {}
            for alias, owners in ambiguous.items():
                targets = called & owners
                if len(targets) != 1:
                    continue
                target = next(iter(targets))
                if target in decompiled:
                    replacements[alias] = rename_map.default_function_name(target)
            if not replacements:
                continue

            aliases = sorted(replacements, key=len, reverse=True)
            pattern = re.compile(
                r"(?<![\w.])(?:"
                + "|".join(map(re.escape, aliases))
                + r")(?![\w.])(?=\s*\()"
            )

            def replace_calls(syntax: str) -> str:
                return pattern.sub(lambda match: replacements[match.group(0)], syntax)

            data["code"] = _transform_c_syntax(data["code"], replace_calls)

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
                var_renames = self.ai.rename_variables(
                    code, display_name, context=context
                )
                if var_renames:
                    safe_renames = filter_variable_renames(code, var_renames)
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
            original_name = sym.get("name", "")
            name = strip_symbol_version(strip_r2_prefix(original_name))
            addr = sym.get("vaddr", sym.get("paddr", 0))
            size = sym.get("size", 0)
            if size <= 0 or size > 65536:
                continue
            # Skip unnamed or trivially small symbols
            if not name or name.startswith("_"):
                continue
            # Never redefine an object the standard headers already declare
            if name in LIBC_GLOBALS:
                continue

            hex_bytes = self.radare.read_bytes_at(hex(addr), size)
            if not isinstance(hex_bytes, str) or not hex_bytes.strip():
                self.logger.warning(
                    "Skipping data object %s at %s: bytes could not be read",
                    name,
                    hex(addr),
                )
                continue
            results.append(
                {
                    "name": name,
                    "original_name": original_name,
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
            {RenameMap._strip_import_prefix(i.get("name", "")) for i in imports} - {""}
        )
        if bare_imports:
            lines.append(f"Imports: {', '.join(bare_imports[:40])}")

        # Exports
        export_names = sorted({e.get("name", "") for e in exports} - {""})
        if export_names:
            lines.append(f"Exports: {', '.join(export_names[:40])}")

        # Strings — pick the most informative (longer ones, skip tiny ones)
        str_values = [
            s.get("string", "") for s in strings if len(s.get("string", "")) >= 4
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
        rename_map: RenameMap,
        context: str,
    ) -> RewriteOutcome:
        """AI-powered rewrite of each decompiled function into clean C.

        Mutates decompiled[name]["renamed_code"] in place with the rewritten
        version.  Also collects any struct definitions and #defines the AI
        inferred and returns them.
        """
        # Skip only what has no body worth rewriting.  The gate used to require
        # 32 bytes, which silently excluded small-but-real functions: a 28-byte
        # bounds check missing its lower bound was left as raw Ghidra output,
        # complete with SBORROW4, where no scanner would recognize it.  Code
        # length is the honest filter -- a thunk has no body regardless of the
        # byte count.
        candidates = [
            (name, data)
            for name, data in decompiled.items()
            if len(data.get("renamed_code", data.get("code", ""))) > 60
        ]

        if not candidates:
            print("  No functions eligible for AI rewrite.")
            return RewriteOutcome((), (), attempted=0, succeeded=0)

        print(
            f"{Fore.BLUE}Rewriting {len(candidates)} functions via AI...{Style.RESET_ALL}"
        )

        all_defines: List[str] = []
        all_structs: List[str] = []
        succeeded = 0

        for func_name, data in tqdm(candidates, desc="AI rewrite", unit="func"):
            code = data.get("renamed_code", data.get("code", ""))
            # The backfill invariant guarantees an emitted C identifier for
            # every function before this pass begins.
            display_name = rename_map.function_renames[func_name]

            result = self.ai.rewrite_function(code, display_name, context)
            if result:
                rewritten = result.get("code", "")
                defines = result.get("defines", [])
                structs = result.get("structs", [])
                if rewritten:
                    # The same constants and structs are usually returned for
                    # hoisting *and* left inline above the function; keeping
                    # both is a redefinition.
                    data["renamed_code"] = strip_hoisted_definitions(
                        rewritten, defines, structs
                    )
                    data["was_rewritten"] = True
                    succeeded += 1
                all_defines.extend(defines)
                all_structs.extend(structs)

        # Deduplicate
        all_defines = list(dict.fromkeys(all_defines))
        all_structs = dedupe_type_definitions(all_structs)

        print(f"  Rewrote {succeeded} of {len(candidates)} functions")
        if all_structs:
            print(f"  AI inferred {len(all_structs)} type definitions")
        if all_defines:
            print(f"  AI suggested {len(all_defines)} #define macros")

        return RewriteOutcome(
            defines=tuple(all_defines),
            structs=tuple(all_structs),
            attempted=len(candidates),
            succeeded=succeeded,
        )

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
