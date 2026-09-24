"""Target-aware C declarations and compiler configuration for static exports."""

import json
import os
from pathlib import Path
import re
import shutil
from typing import Dict, List, Optional


def find_clang() -> Optional[str]:
    configured = os.getenv("CLANG_PATH")
    if configured:
        path = shutil.which(configured)
        if not path:
            raise ValueError("CLANG_PATH does not name an executable compiler")
        return path
    for name in ("clang", "clang-21", "clang-20", "clang-19", "clang-18"):
        path = shutil.which(name)
        if path:
            return path
    return None


def target_triple(info: Dict) -> Optional[str]:
    arch, bits = str(info.get("architecture", "")).lower(), info.get("bits")
    fmt = str(info.get("format", "")).lower()
    big = info.get("endianness") == "big"
    if fmt in ("pe", "pe32", "pe32+", "portable executable (pe)"):
        if arch in ("x86", "x86_64", "i386") and not big:
            return {32: "i686-pc-windows-msvc", 64: "x86_64-pc-windows-msvc"}.get(bits)
        return None
    if fmt and "elf" not in fmt and "executable and linking" not in fmt:
        return None
    if arch in ("x86", "x86_64", "i386") and not big:
        return {32: "i386-unknown-linux-gnu", 64: "x86_64-unknown-linux-gnu"}.get(bits)
    if arch in ("arm", "aarch64"):
        if bits == 64:
            return (
                "aarch64_be-unknown-linux-gnu" if big else "aarch64-unknown-linux-gnu"
            )
        if bits == 32:
            return "armeb-unknown-linux-gnueabi" if big else "arm-unknown-linux-gnueabi"
    return None


def project_info(root: str) -> Dict:
    try:
        value = json.loads((Path(root) / "TARGET.json").read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def compiler_flags(info: Dict, *, clang: bool) -> List[str]:
    flags = ["-std=gnu17", "-fsyntax-only", "-w"]
    triple = target_triple(info)
    if clang and triple:
        flags.extend(["-target", triple])
    if clang:
        # Ghidra can name pointers with explicit widths, including PE image
        # offsets. Clang's __ptr32/__ptr64 retain their pointer type and layout.
        flags.extend(["-ferror-limit=0", "-fms-extensions"])
    if info.get("abi"):
        flags.extend(["-ffreestanding", "-fno-builtin"])
        # These exports use only project declarations and compiler resource
        # headers; host libc must not silently supply another architecture's ABI.
        if clang:
            flags.append("-nostdlibinc")
    return flags


# C/POSIX signatures expressed using target-sized types. Keeping sink names and
# their argument positions is essential for scanner modelling. Recovered types
# supply nonstandard APIs; this table does not substitute implementation bodies.
STANDARD_PROTOTYPES = {
    "malloc": "void *malloc(size_t)",
    "calloc": "void *calloc(size_t, size_t)",
    "realloc": "void *realloc(void *, size_t)",
    "free": "void free(void *)",
    "memcpy": "void *memcpy(void *, const void *, size_t)",
    "memmove": "void *memmove(void *, const void *, size_t)",
    "memset": "void *memset(void *, int, size_t)",
    "memcmp": "int memcmp(const void *, const void *, size_t)",
    "strcpy": "char *strcpy(char *, const char *)",
    "strncpy": "char *strncpy(char *, const char *, size_t)",
    "strcat": "char *strcat(char *, const char *)",
    "strncat": "char *strncat(char *, const char *, size_t)",
    "strlen": "size_t strlen(const char *)",
    "strcmp": "int strcmp(const char *, const char *)",
    "strncmp": "int strncmp(const char *, const char *, size_t)",
    "strchr": "char *strchr(const char *, int)",
    "strstr": "char *strstr(const char *, const char *)",
    "strdup": "char *strdup(const char *)",
    "printf": "int printf(const char *, ...)",
    "sprintf": "int sprintf(char *, const char *, ...)",
    "snprintf": "int snprintf(char *, size_t, const char *, ...)",
    "puts": "int puts(const char *)",
    "system": "int system(const char *)",
    "getenv": "char *getenv(const char *)",
    "exit": "void exit(int)",
    "abort": "void abort(void)",
    "read": "ssize_t read(int, void *, size_t)",
    "write": "ssize_t write(int, const void *, size_t)",
    "readlink": "ssize_t readlink(const char *, char *, size_t)",
    "recvmsg": "ssize_t recvmsg(int, struct msghdr *, int)",
    "sendmsg": "ssize_t sendmsg(int, const struct msghdr *, int)",
    "isblank": "int isblank(int)",
}


def target_declarations(imports: List[Dict], definitions: List[str]) -> str:
    from clawmark.reconstruction.writer import (
        BUILTIN_TYPE_NAMES,
        LIBC_GLOBALS,
        RUNTIME_DECLARED,
        RenameMap,
        dedupe_type_definitions,
        type_definition_names,
    )

    declarations = dedupe_type_definitions(
        definitions, reserved_identifiers=BUILTIN_TYPE_NAMES
    )
    provided = set().union(*(type_definition_names(value) for value in declarations))
    lines = ["/* Target declarations recovered for static source analysis. */"]
    if "ssize_t" not in provided:
        lines.append("typedef __PTRDIFF_TYPE__ ssize_t;")
    if "FILE" not in provided:
        lines.append("typedef struct _IO_FILE FILE;")
    lines.extend(["struct msghdr;", "struct sockaddr;", "struct timeval;"])
    seen = set()
    for item in imports:
        if item.get("unresolved_overload"):
            continue
        original = RenameMap._strip_import_prefix(item.get("name", ""))
        name = item.get("c_name") or original
        if name in seen or not re.fullmatch(r"[A-Za-z_]\w*", name):
            continue
        seen.add(name)
        if name in LIBC_GLOBALS or name in RUNTIME_DECLARED:
            continue
        prototype = STANDARD_PROTOTYPES.get(name)
        if prototype is None:
            recovered = item.get("signature", "").strip().rstrip(";")
            if item.get("c_name"):
                recovered = re.sub(
                    r"(?<![\w.])" + re.escape(original) + r"(?=\s*\()",
                    name,
                    recovered,
                    count=1,
                )
            prototype = (
                recovered
                if recovered and item.get("signature_source") != "DEFAULT"
                else f"int {name}()"
            )
        lines.append(f"extern {prototype};")
    lines.extend(
        [
            "extern FILE *stdin, *stdout, *stderr;",
            "extern char *optarg;",
            "extern int optind, opterr, optopt;",
            "extern char **environ;",
        ]
    )
    return "\n".join(lines)


def order_type_declarations(declarations: List[str]) -> List[str]:
    """Order dependencies within each preprocessor scope, never across directives."""
    from clawmark.reconstruction.writer import is_preprocessor_directive

    result, block = [], []
    for declaration in declarations:
        if is_preprocessor_directive(declaration):
            result.extend(_order_type_block(block))
            result.append(declaration)
            block = []
        else:
            block.append(declaration)
    result.extend(_order_type_block(block))
    return result


def _order_type_block(declarations: List[str]) -> List[str]:
    """Order typedef dependencies, retaining cycles for truthful diagnostics."""
    from clawmark.reconstruction.writer import type_definition_names

    owners, tag_owners, aliases = {}, {}, {}
    for index, declaration in enumerate(declarations):
        for name in type_definition_names(declaration):
            if " " not in name:
                owners[name] = index
            elif "{" in declaration:
                tag_owners[name] = index
        alias = re.match(
            r"\s*typedef\s+(struct|union)\s+(\w+)\s+(\w+)\s*[,;]", declaration
        )
        if alias:
            aliases[alias[3]] = f"{alias[1]} {alias[2]}"
    dependencies = []
    for index, declaration in enumerate(declarations):
        needed = {
            owners[token]
            for token in re.findall(r"\b[A-Za-z_]\w*\b", declaration)
            if token in owners and owners[token] != index
        }
        if "{" in declaration:
            body = declaration.split("{", 1)[1]
            for field in body.split(";"):
                field = re.sub(r"/\*.*?\*/", " ", field, flags=re.DOTALL).strip()
                if "(" in field:
                    continue
                tagged = re.match(r"(struct|union)\s+(\w+)\s+\w+", field)
                value = re.match(r"(\w+)\s+\w+", field)
                tag = (
                    f"{tagged[1]} {tagged[2]}"
                    if tagged
                    else aliases.get(value[1])
                    if value
                    else None
                )
                if tag in tag_owners and tag_owners[tag] != index:
                    needed.add(tag_owners[tag])
        dependencies.append(needed)
    result, emitted = [], set()
    while len(emitted) < len(declarations):
        ready = [
            i
            for i, deps in enumerate(dependencies)
            if i not in emitted and deps <= emitted
        ]
        if not ready:
            ready = [i for i in range(len(declarations)) if i not in emitted]
        for index in ready:
            emitted.add(index)
            result.append(declarations[index])
    return result


def type_namespace(
    definitions: List[str], imports: List[Dict], layouts: Optional[Dict] = None
):
    """Preserve recovered typedefs that collide with APIs or compiler headers."""
    from clawmark.reconstruction.writer import (
        RenameMap,
        _typedef_aliases,
        sanitize_c_identifier,
    )
    from clawmark.reconstruction.native_types import prepare_type_declarations

    definitions, mapping = prepare_type_declarations(definitions, layouts or {})

    imported = {
        RenameMap._strip_import_prefix(name)
        for item in imports
        for name in (item.get("name", ""), item.get("c_name", ""))
        if name
    }
    # stddef.h supplies wchar_t. Ghidra can recover a different signedness or
    # width, so retain that type under its own name instead of replacing it.
    reserved = imported | {"wchar_t"}
    aliases = set().union(*(_typedef_aliases(item) for item in definitions))
    used = aliases | reserved | set(mapping.values())
    for name in sorted(aliases & reserved):
        base, suffix = sanitize_c_identifier("target_type_" + name), 2
        replacement = base
        while replacement in used:
            replacement = f"{base}_{suffix}"
            suffix += 1
        used.add(replacement)
        mapping[name] = replacement
    return [
        rewrite_type_names(item, mapping, declaration=True) for item in definitions
    ], mapping


def rewrite_type_names(
    source: str, mapping: Dict[str, str], *, declaration: bool = False
) -> str:
    from clawmark.reconstruction.writer import _transform_c_syntax, _masked_c_syntax
    from clawmark.reconstruction.symbols import ReferenceMatcher, local_identifiers

    if not mapping:
        return source
    shadowed = set() if declaration else local_identifiers(_masked_c_syntax(source))
    matcher = ReferenceMatcher(mapping)

    def rewrite(syntax):
        def replace(match):
            name = match.group()
            if name not in mapping or name in shadowed:
                return name
            before, after = syntax[: match.start()], syntax[match.end() :]
            if re.search(r"\b(struct|union|enum)\s+$", before):
                return name if re.fullmatch(r"[A-Za-z_]\w*", name) else mapping[name]
            if declaration:
                return mapping[name]
            if re.search(r"(?:&|::|->)\s*$", before) or re.match(r"\s*::", after):
                return name
            if re.search(r"\(\s*$", before) and re.match(r"\s*\)", after):
                # A known, unshadowed type in (T)(expression) is a cast. The
                # following parentheses do not turn it into a function name.
                return mapping[name]
            if re.match(r"\s*\(", after) or re.match(r"\s*\)\s*\(", after):
                return name
            if re.match(r"\s*(?:\*|[A-Za-z_])", after) or re.search(r"\(\s*$", before):
                return mapping[name]
            return name

        return matcher.sub(replace, syntax)

    return _transform_c_syntax(source, rewrite)
