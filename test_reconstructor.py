#!/usr/bin/env python3
"""Regression tests for the properties reconstructed C has to hold.

These cover the invariants that decide whether a SAST scanner can actually use
ClawMark's output. Each one corresponds to a bug that made the emitted project
unparseable or made it lie about the binary, so a failure here means findings
are being lost or fabricated — not merely that the output looks untidy.

Pure functions only: no radare2, no LLM, no network. Run with
``python test_reconstructor.py``.
"""

import sys

import reconstructor
import zeropath_client
from reconstructor import (
    C_KEYWORDS,
    IMPORT_TO_HEADER,
    ProjectWriter,
    RenameMap,
    clean_decompiler_output,
    escape_c_string,
    sanitize_c_identifier,
    strip_r2_prefix,
)

failures: list = []


def check(condition: bool, description: str, detail: str = ""):
    if condition:
        print(f"  PASS  {description}")
    else:
        print(f"  FAIL  {description}")
        if detail:
            print(f"        {detail}")
        failures.append(description)


def test_identifiers_are_valid_c():
    """radare2 names contain dots, which are not legal in a C identifier."""
    print("\nIdentifier sanitization")
    cases = {
        "sym._init": "_init",
        "entry.fini0": "fini0",
        "sym.imp.printf": "printf",
        "_reloc.stdout": "stdout",
        "_obj.__dso_handle": "__dso_handle",
        "fcn.00401a2c": "00401a2c",
        "loc.imp.__register_frame_info": "__register_frame_info",
    }
    for raw, expected_stem in cases.items():
        got = sanitize_c_identifier(raw)
        check(
            "." not in got,
            f"{raw!r} yields a dot-free identifier",
            f"got {got!r}",
        )
        check(
            got == expected_stem or got == f"func_{expected_stem}",
            f"{raw!r} keeps its meaningful stem",
            f"got {got!r}, expected stem {expected_stem!r}",
        )

    check(
        sanitize_c_identifier("int") not in C_KEYWORDS,
        "a name colliding with a C keyword is escaped",
        f"got {sanitize_c_identifier('int')!r}",
    )
    check(
        sanitize_c_identifier("0bad")[0].isalpha()
        or sanitize_c_identifier("0bad")[0] == "_",
        "a name starting with a digit is made legal",
        f"got {sanitize_c_identifier('0bad')!r}",
    )
    check(
        strip_r2_prefix("_init") == "_init",
        "a leading underscore that is not a prefix is preserved",
        f"got {strip_r2_prefix('_init')!r}",
    )


def test_underscore_prefixed_symbols_are_cleaned():
    """A \\b anchor does not match before 'reloc' in '_reloc.stdout'."""
    print("\nDecompiler symbol cleanup")
    cleaned = clean_decompiler_output("    setvbuf(_reloc.stdout, 0, 2, 0);")
    check(
        "_reloc." not in cleaned and "stdout" in cleaned,
        "underscore-prefixed reloc. prefix is stripped",
        f"got {cleaned.strip()!r}",
    )

    cleaned = clean_decompiler_output("    x = _obj.__dso_handle;")
    check(
        "_obj." not in cleaned,
        "underscore-prefixed obj. prefix is stripped",
        f"got {cleaned.strip()!r}",
    )


def test_frame_bookkeeping_is_removed():
    """Ghidra's return-address stores read as pointer writes to a taint engine."""
    print("\nStack bookkeeping removal")
    code = "\n".join(
        [
            "    *(*0x20 - 0x20) = 0x21cf;",
            "    setvbuf(stdout, 0, 2, 0);",
            "    *(puVar7 - 8) = 0x2202;",
            "    puVar7 = puVar7;",
            "    real_store[i] = 5;",
        ]
    )
    cleaned = clean_decompiler_output(code)
    check("0x21cf" not in cleaned, "frame-base return-address store is dropped")
    check("0x2202" not in cleaned, "register-relative return-address store is dropped")
    check("puVar7 = puVar7" not in cleaned, "self-assignment is dropped")
    check("real_store[i] = 5;" in cleaned, "a genuine store is preserved")
    check("setvbuf(stdout, 0, 2, 0);" in cleaned, "a genuine call is preserved")


def test_string_references_are_never_fabricated():
    """A wrong literal is worse than a gap: a scanner reads these as real data."""
    print("\nString reference resolution")
    str_map = {"str.GET__api_v1": "GET /api/v1"}
    cleaned = clean_decompiler_output(
        "    send(fd, str.GET__api_v1, 11, 0);", str_map=str_map
    )
    check(
        '"GET /api/v1"' in cleaned,
        "a mapped flag resolves to its true contents",
        f"got {cleaned.strip()!r}",
    )

    # Unmapped: must not invent a literal by de-mangling the flag name.
    cleaned = clean_decompiler_output("    puts(str.Some_Unknown_Text);")
    check(
        '"Some Unknown Text"' not in cleaned,
        "an unresolved flag is not turned into a fabricated literal",
        f"got {cleaned.strip()!r}",
    )


def test_string_escaping():
    print("\nC string escaping")
    check(escape_c_string('say "hi"') == 'say \\"hi\\"', "double quotes are escaped")
    check(escape_c_string("a\\b") == "a\\\\b", "backslashes are escaped")
    check(escape_c_string("line\n") == "line\\n", "newlines are escaped")
    check(escape_c_string("\x01") == "\\x01", "non-printables are hex-escaped")


def test_signature_recovery():
    """radare2's 'afs' emits a trailing semicolon that defeated the old regex."""
    print("\nFunction signature recovery")
    proto = ProjectWriter._apply_rename_to_signature(
        "int main (int argc, char **argv, char **envp);", "main"
    )
    check(
        proto == "int main(int argc, char **argv, char **envp)",
        "a signature with a trailing semicolon parses",
        f"got {proto!r}",
    )
    check(
        "void" not in proto.split()[0],
        "parameter types are not discarded to a void stub",
        f"got {proto!r}",
    )


def test_prototype_matches_definition():
    """A prototype that disagrees with its definition is a conflicting declaration."""
    print("\nPrototype extraction")
    body = "/* a comment */\nulong handle(int fd, char *buf)\n\n{\n    return 0;\n}"
    proto = ProjectWriter._extract_prototype(body, "handle")
    check(
        proto == "ulong handle(int fd, char *buf)",
        "the prototype is read from the definition",
        f"got {proto!r}",
    )

    # A call inside the body must never be mistaken for the signature.
    body = "void run(void)\n{\n    int rc = other_function(1, 2);\n}"
    proto = ProjectWriter._extract_prototype(body, "run")
    check(
        proto == "void run(void)",
        "a call in the body is not mistaken for the signature",
        f"got {proto!r}",
    )


def test_libc_is_not_redeclared():
    """'extern void printf();' after #include <stdio.h> is a hard compile error."""
    print("\nImport declarations")
    writer = ProjectWriter("/nonexistent", {"file_name": "sample"})
    imports = [
        {"name": "sym.imp.printf"},
        {"name": "sym.imp.strcpy"},
        {"name": "sym.imp.JNAP_Custom_Handler"},
    ]
    header = writer._generate_types_header(imports)

    for libc_name in ("printf", "strcpy"):
        check(
            f"extern int {libc_name}(" not in header
            and f"extern void {libc_name}(" not in header,
            f"{libc_name} is not redeclared alongside its real header",
        )
        check(
            f"#include <{IMPORT_TO_HEADER[libc_name]}>" in header,
            f"{libc_name} pulls in <{IMPORT_TO_HEADER[libc_name]}>",
        )
    check(
        "extern int JNAP_Custom_Handler();" in header,
        "an import with no standard header still gets a declaration",
    )


def test_generated_markers_are_absent():
    """ZeroPath silently excludes files whose header says '@generated'."""
    print("\nScanner exclusion markers")
    writer = ProjectWriter("/nonexistent", {"file_name": "sample"})
    artifacts = {
        "types.h": writer._generate_types_header([]),
        "intrinsics header": reconstructor.generate_intrinsics_header(),
    }
    for label, content in artifacts.items():
        lowered = content.lower()
        for marker in zeropath_client.GENERATED_CODE_MARKERS:
            check(
                marker not in lowered,
                f"{label} does not contain the {marker!r} exclusion marker",
            )


def test_every_function_gets_an_identifier():
    """Functions the AI declines to rename still need a legal C name."""
    print("\nRename backfill")
    decompiled = {
        "sym._init": {"code": "", "address": "0x1000", "size": 16},
        "entry.fini0": {"code": "", "address": "0x2000", "size": 32},
        "fcn.00401a2c": {"code": "", "address": "0x401a2c", "size": 64},
    }
    rename_map = RenameMap()
    reconstructor.Reconstructor._backfill_renames(decompiled, rename_map)

    for original in decompiled:
        emitted = rename_map.function_renames.get(original)
        check(
            emitted is not None and "." not in emitted,
            f"{original!r} maps to a legal identifier",
            f"got {emitted!r}",
        )
    check(
        len(set(rename_map.function_renames.values()))
        == len(rename_map.function_renames),
        "backfilled names are unique",
    )


def main():
    print("ClawMark reconstruction invariants")
    test_identifiers_are_valid_c()
    test_underscore_prefixed_symbols_are_cleaned()
    test_frame_bookkeeping_is_removed()
    test_string_references_are_never_fabricated()
    test_string_escaping()
    test_signature_recovery()
    test_prototype_matches_definition()
    test_libc_is_not_redeclared()
    test_generated_markers_are_absent()
    test_every_function_gets_an_identifier()

    print()
    if failures:
        print(f"{len(failures)} check(s) failed:")
        for name in failures:
            print(f"  - {name}")
        return 1
    print("All checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
