#!/usr/bin/env python3
"""Regression tests for the properties reconstructed C has to hold.

These cover the invariants that decide whether a SAST scanner can actually use
ClawMark's output. Each one corresponds to a bug that made the emitted project
unparseable or made it lie about the binary, so a failure here means findings
are being lost or fabricated — not merely that the output looks untidy.

Local-only: no radare2 subprocess, LLM, network, sample execution, or upload.
A C compiler is required for the emitted-project parse oracle. Run with
``python -m tests.test_reconstructor`` or standard unittest discovery.
"""

import json
import os
import sys
import tempfile
import unittest

from clawmark.llm import analyzer as ai_analyzer
from clawmark import cli as clawmark
from clawmark import database
from clawmark.llm import provider as llm_provider
from clawmark.backends import radare2 as radare_analyzer
from clawmark.reconstruction import writer as reconstructor
from clawmark.validation import compiler as validator
from clawmark import zeropath as zeropath_client
from clawmark.reconstruction.writer import (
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

    # A versioned libc import must reduce to its plain name, or the
    # LIBC_GLOBALS filter misses it and stdout gets emitted as a byte array
    # that conflicts with the real declaration in <stdio.h>.
    check(
        reconstructor.strip_symbol_version("stdout@@GLIBC_2.2.5") == "stdout",
        "an ELF symbol-version suffix is stripped",
        f"got {reconstructor.strip_symbol_version('stdout@@GLIBC_2.2.5')!r}",
    )
    check(
        reconstructor.strip_symbol_version("stdout") in reconstructor.LIBC_GLOBALS,
        "the stripped name matches the libc-globals filter",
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


def test_decompiler_cleanup_preserves_ambiguous_operations():
    """Text patterns must not delete real memory writes or mutate literals."""
    print("\nSemantics-preserving decompiler cleanup")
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
    check("0x21cf" in cleaned, "an ambiguous frame-relative store is preserved")
    check("0x2202" in cleaned, "an ambiguous register-relative store is preserved")
    check("puVar7 = puVar7" not in cleaned, "self-assignment is dropped")
    check("real_store[i] = 5;" in cleaned, "a genuine store is preserved")
    check("setvbuf(stdout, 0, 2, 0);" in cleaned, "a genuine call is preserved")

    literals = clean_decompiler_output(
        'double ratio = 1.5; const char *s = "sym.imp.printf completed.0 str.X";'
    )
    check("1.5" in literals, "a decimal literal is not rewritten as an identifier")
    check(
        '"sym.imp.printf completed.0 str.X"' in literals,
        "identifiers inside string literals are left byte-for-byte intact",
    )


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
    check(
        escape_c_string("\x01A") == '\\x01""A',
        "a hex escape cannot consume an adjacent hexadecimal character",
        f"got {escape_c_string(chr(1) + 'A')!r}",
    )

    generated = "\n".join(
        ProjectWriter._generate_string_constants(
            [{"string": "\x01A", "vaddr": 0x1000, "section": ".rodata"}]
        )
    )
    check(
        '\\x01""A' in generated,
        "emitted string constants use the canonical C escaper",
        generated,
    )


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

    # A rewritten main often opens with a block of extern forward declarations.
    # Folded into the signature they land in functions.h and then conflict with
    # the real definitions they duplicate.
    body = (
        "extern int g_count;\n"
        "extern void read_line(char *b, int n);\n\n"
        "int main(int argc, char **argv)\n{\n}"
    )
    proto = ProjectWriter._extract_prototype(body, "main")
    check(
        proto == "int main(int argc, char **argv)",
        "leading extern declarations are not folded into the prototype",
        f"got {proto!r}",
    )

    # A rewritten function often opens with the #define it introduced. Folded
    # into the signature that produces a header line that cannot parse, and the
    # header is included by every source file.
    body = '/* doc */\n#define URL "http://x/y"\n\nvoid log_event(const char *m)\n{\n}'
    proto = ProjectWriter._extract_prototype(body, "log_event")
    check(
        proto == "void log_event(const char *m)",
        "a preprocessor directive above the definition is not treated as a return type",
        f"got {proto!r}",
    )

    # radare2 reports "signed int64_t arg1"; signedness cannot be applied to a
    # typedef, so that is a syntax error in the generated header.
    proto = ProjectWriter._apply_rename_to_signature(
        "void sym.delete_record (signed int64_t arg1);", "delete_record"
    )
    check(
        proto == "void delete_record(int64_t arg1)",
        "redundant signedness on a fixed-width typedef is dropped",
        f"got {proto!r}",
    )
    check(
        reconstructor._drop_redundant_signedness("(unsigned int a, signed char b)")
        == "(unsigned int a, signed char b)",
        "genuine signed/unsigned base types are preserved",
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


def test_single_file_project_is_self_consistent():
    """Single-file mode must point build tools at the files it actually writes."""
    print("\nSingle-file project layout")
    with tempfile.TemporaryDirectory(prefix="clawmark-single-") as output_dir:
        writer = ProjectWriter(
            output_dir,
            {"file_name": "1-sample", "architecture": "x86"},
        )
        decompiled = {
            "sym.main": {
                "code": "int main(void)\n{\n    return 0;\n}",
                "renamed_code": "int main(void)\n{\n    return 0;\n}",
                "address": "0x1000",
                "size": 16,
            }
        }
        rename_map = RenameMap()
        rename_map.add_function_rename("sym.main", "main")
        rename_map.resolve_conflicts()
        writer.write_project(
            {"main.c": ["sym.main"]},
            decompiled,
            rename_map,
            imports=[],
            single_file=True,
        )

        makefile = open(os.path.join(output_dir, "Makefile"), encoding="utf-8").read()
        cmake = open(
            os.path.join(output_dir, "CMakeLists.txt"), encoding="utf-8"
        ).read()
        header = open(
            os.path.join(output_dir, "reconstructed.h"), encoding="utf-8"
        ).read()
        check(
            "reconstructed.c" in makefile and "src/reconstructed.c" not in makefile,
            "Makefile references the root single-file source",
        )
        check(
            "reconstructed.c" in cmake and "src/reconstructed.c" not in cmake,
            "CMake references the root single-file source",
        )
        check(
            '#include "types.h"' not in header,
            "the combined header does not include a nonexistent types.h",
        )
        check(
            "CLAWMARK_BINARY_1_SAMPLE_FUNCTIONS_H" in header,
            "a digit-leading binary name yields a legal header guard",
        )

        report = validator.validate_project(output_dir)
        check(
            report.is_parseable,
            "the complete single-file project parses",
            "; ".join(d.message for d in report.parse_errors),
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


def test_recovered_types_dedupe_by_name():
    """Each function is rewritten separately, so the same type comes back often.

    Exact-string dedup misses cosmetic differences, and emitting one enum three
    times is three redeclaration errors in the generated header.
    """
    print("\nRecovered type deduplication")
    variants = [
        "enum menu_choice { MENU_ALLOC = 1, MENU_FREE = 2 };",
        "enum menu_choice {\n    MENU_ALLOC = 1,\n    MENU_FREE = 2\n};",
        "/* Menu selection */\nenum menu_choice { MENU_ALLOC = 1, MENU_FREE = 2 };",
        "struct chunk { int size; };",
    ]
    deduped = reconstructor.dedupe_type_definitions(variants)
    check(
        len(deduped) == 2,
        "differently-formatted copies of one enum collapse to a single definition",
        f"got {len(deduped)}: {deduped}",
    )
    check(
        any("struct chunk" in d for d in deduped),
        "a genuinely different type is preserved",
    )

    # Enum members leak into the enclosing scope, so two enums with different
    # tags but the same members still collide. Struct fields are scoped and do not.
    colliding_enums = [
        "enum menu_choice { MENU_ADD = 1, MENU_QUIT = 5 };",
        "enum menu_option { MENU_ADD = 1, MENU_QUIT = 5 };",
    ]
    check(
        len(reconstructor.dedupe_type_definitions(colliding_enums)) == 1,
        "differently-tagged enums with the same members collapse to one",
        f"got {reconstructor.dedupe_type_definitions(colliding_enums)}",
    )
    same_field = [
        "struct record { int id; };",
        "struct chunk { int id; };",
    ]
    check(
        len(reconstructor.dedupe_type_definitions(same_field)) == 2,
        "two structs sharing a field name both survive",
    )
    check(
        reconstructor.type_definition_key(variants[0])
        == reconstructor.type_definition_key(variants[2]),
        "a leading comment does not change a type's identity",
    )
    check(
        reconstructor.type_definition_key("typedef unsigned int handle_t;")
        == "typedef handle_t",
        "a typedef is keyed on the name it introduces",
        f"got {reconstructor.type_definition_key('typedef unsigned int handle_t;')!r}",
    )

    reserved = reconstructor.dedupe_type_definitions(
        [
            "typedef unsigned int occupied;",
            "enum flags { occupied = 1 };",
            "struct occupied { int value; };",
        ],
        reserved_identifiers={"occupied"},
    )
    check(
        reserved == ["struct occupied { int value; };"],
        "reserved ordinary names reject typedefs and enum members but not struct tags",
        f"got {reserved}",
    )
    macros = reconstructor.filter_macro_definitions(
        [
            "#define parse_record 1",
            "#define record_t 2",
            "#define SAFE_LIMIT 3",
        ],
        {"parse_record", "record_t"},
    )
    check(
        macros == ["#define SAFE_LIMIT 3"],
        "macros cannot reuse function or type identifiers",
        f"got {macros}",
    )


def test_variable_rename_sets_reach_a_fixed_point():
    """A rejected target can make another otherwise-valid rename collide."""
    print("\nVariable rename fixed point")
    code = "int f(void) { int a = 0; int b = 1; return a + b; }"
    chained = reconstructor.filter_variable_renames(code, {"a": "b", "b": "int"})
    check(
        chained == {},
        "a -> b is rejected once rejected b -> int leaves b live",
        f"got {chained}",
    )
    swapped = reconstructor.filter_variable_renames(code, {"a": "b", "b": "a"})
    check(
        swapped == {"a": "b", "b": "a"},
        "a simultaneous variable-name swap remains valid",
        f"got {swapped}",
    )


def test_hoisted_definitions_are_not_left_inline():
    """A rewritten function returns its constants and structs *and* keeps them.

    They are hoisted into types.h, so leaving the inline copy is a redefinition
    ("redefinition of 'struct record'"). Only what was actually hoisted may be
    removed -- deleting anything else would leave the body undeclared.
    """
    print("\nHoisted definition stripping")
    code = "\n".join(
        [
            "#define MAX_RECORDS 64",
            "#define PRIVATE_ONLY 1",
            "",
            "struct record {",
            "    int id;",
            "};",
            "",
            "/* doc comment */",
            "void delete_record(int i)",
            "{",
            "    ;",
            "}",
        ]
    )
    out = reconstructor.strip_hoisted_definitions(
        code, ["#define MAX_RECORDS 64"], ["struct record { int id; };"]
    )
    check(
        "#define MAX_RECORDS" not in out, "a hoisted #define is removed from the body"
    )
    check("#define PRIVATE_ONLY" in out, "a define that was not hoisted is preserved")
    check("struct record {" not in out, "a hoisted struct is removed from the body")
    check("void delete_record(int i)" in out, "the function itself survives")
    check("/* doc comment */" in out, "the function's doc comment survives")

    kept_all = reconstructor.strip_hoisted_definitions(code, [], [])
    check(
        "#define MAX_RECORDS" in kept_all and "struct record {" in kept_all,
        "definitions stay put when nothing was hoisted",
    )

    # Redundant extern declarations always go: functions.h already declares
    # every reconstructed function, and the model's version routinely disagrees
    # on a parameter type, which is a conflicting declaration.
    with_externs = "\n".join(
        [
            "/* doc */",
            "extern void read_line(char *buf, int size);",
            "",
            "int main(void)",
            "{",
            "    return 0;",
            "}",
        ]
    )
    out = reconstructor.strip_hoisted_definitions(with_externs, [], [])
    check(
        "extern void read_line" not in out, "a redundant extern declaration is removed"
    )
    check("int main(void)" in out, "the function survives extern stripping")
    check("/* doc */" in out, "the doc comment survives extern stripping")


def test_model_output_is_filtered_before_reaching_c():
    """A model asked for types will sometimes return a variable declaration."""
    print("\nModel output validation")
    from clawmark.llm.analyzer import AIAnalyzer

    kept = AIAnalyzer._keep_type_definitions(
        [
            "struct node { int v; };",
            "const char *gear[255];",  # a declaration, not a type definition
            "enum color { RED };",
            "/* comment */\ntypedef int handle_t;",
            "struct injected { int v; }; int hidden_global;",
            "struct node object;",
            "",
        ]
    )
    check(
        not any("gear" in k for k in kept),
        "a variable declaration is rejected from the types header",
        f"got {kept}",
    )
    check(
        not any("hidden_global" in k or "object" in k for k in kept),
        "a type response cannot append an object declaration",
        f"got {kept}",
    )
    check(len(kept) == 3, "genuine type definitions survive", f"got {len(kept)}")

    defines = AIAnalyzer._keep_defines(
        [
            "#define MAX 10",
            "MAX = 10",
            "#define A 1\n#define B 2",
            "#define OK 1",
            "#define strcpy safe_copy",
            "#define CALL(x) (x)",
            "#define HIDE 1 /* comment out following code",
        ]
    )
    check(
        defines == ["#define MAX 10", "#define OK 1"],
        "only well-formed single #define lines survive",
        f"got {defines}",
    )


def test_adversarial_model_output_is_rejected():
    """Model JSON is untrusted even when structured output was requested."""
    print("\nAdversarial model-output boundaries")

    class StaticProvider:
        def __init__(self, response):
            self.response = response
            self.last_kwargs = {}

        def chat(self, **kwargs):
            self.last_kwargs = kwargs
            return self.response

    provider = StaticProvider(
        json.dumps(
            {
                "purpose": "copies a record",
                "vulnerabilities": [
                    {
                        "type": "buffer_overflow",
                        "severity": 8,
                        "description": "unbounded copy",
                        "confidence": 0.9,
                    }
                ],
                "ai_analysis": "The destination has a fixed size.",
            }
        )
    )
    analyzer = ai_analyzer.AIAnalyzer(model_name="test", provider=provider)
    analyzer._verified = True
    result = analyzer._analyze_function_consolidated("copy_record", "strcpy(a, b)")
    check(
        result is not None and result["vulnerabilities"][0]["severity"] == "HIGH",
        "legacy numeric severities are normalized before persistence",
        f"got {result}",
    )

    provider.response = json.dumps(
        {
            "renames": [
                {"old_name": "fcn.1000", "new_name": "parse_record"},
                {"old_name": "printf", "new_name": "hijack_import"},
                {"old_name": "fcn.2000", "new_name": "while"},
                {"old_name": "fcn.3000", "new_name": "not-valid"},
            ]
        }
    )
    renames = analyzer.rename_functions_batch(
        [
            {"name": "fcn.1000", "code": "int f(void) { return 0; }"},
            {"name": "fcn.2000", "code": "int g(void) { return 0; }"},
        ]
    )
    check(
        renames == {"fcn.1000": "parse_record"},
        "function rename keys and values are allowlisted",
        f"got {renames}",
    )
    rename_schema = provider.last_kwargs["response_format"]["json_schema"]
    strict_schema = llm_provider.CodexProvider.to_strict_schema(rename_schema)
    check(
        strict_schema["properties"]["renames"]["type"] == "array"
        and strict_schema["properties"]["renames"]["items"]["additionalProperties"]
        is False,
        "rename output has a strict-schema-compatible array shape",
    )

    provider.response = json.dumps(
        {
            "renames": [
                {"old_name": "fcn.1000", "new_name": "first_choice"},
                {"old_name": "fcn.1000", "new_name": "ordered_override"},
                {"old_name": "fcn.2000", "new_name": "shared_name"},
                {"old_name": "fcn.3000", "new_name": "shared_name"},
            ]
        }
    )
    ambiguous = analyzer.rename_functions_batch(
        [
            {"name": "fcn.1000", "code": "int f(void) { return 0; }"},
            {"name": "fcn.2000", "code": "int g(void) { return 0; }"},
            {"name": "fcn.3000", "code": "int h(void) { return 0; }"},
        ]
    )
    check(
        ambiguous == {"fcn.2000": "shared_name"},
        "duplicate old keys and colliding new names cannot silently override",
        f"got {ambiguous}",
    )

    provider.response = json.dumps(
        {
            "renames": [
                {"old_name": "fcn.1000", "new_name": "not-valid"},
                {"old_name": "fcn.1000", "new_name": "valid_second_choice"},
                {"old_name": "fcn.2000", "new_name": "independent_choice"},
            ]
        }
    )
    invalid_first = analyzer.rename_functions_batch(
        [
            {"name": "fcn.1000", "code": "int f(void) { return 0; }"},
            {"name": "fcn.2000", "code": "int g(void) { return 0; }"},
        ]
    )
    check(
        invalid_first == {"fcn.2000": "independent_choice"},
        "an invalid first duplicate still makes that old name ambiguous",
        f"got {invalid_first}",
    )

    provider.response = json.dumps(
        {
            "renames": [
                {"old_name": "var_8h", "new_name": "record_count"},
                {"old_name": "local_10h", "new_name": "return"},
                {"old_name": "malloc", "new_name": "allocator"},
            ]
        }
    )
    variable_renames = analyzer.rename_variables(
        "int f(void) { int var_8h; int local_10h; return var_8h; }", "f"
    )
    check(
        variable_renames == {"var_8h": "record_count"},
        "variable renames cannot target imports, absent names, or keywords",
        f"got {variable_renames}",
    )

    original = "int expected(void)\n{\n    return 0;\n}"
    provider.response = json.dumps(
        {
            "code": "int other(void) { return 0; }",
            "signature": "int other(void)",
            "defines": [],
            "structs": [],
        }
    )
    check(
        analyzer.rewrite_function(original, "expected") is None,
        "a rewrite cannot replace the requested function with another one",
    )

    provider.response = json.dumps(
        {
            "code": (
                "int expected(void) { int hidden(void) { return 1; } return hidden(); }"
            ),
            "signature": "int expected(void)",
            "defines": [],
            "structs": [],
        }
    )
    check(
        analyzer.rewrite_function(original, "expected") is None,
        "a GNU nested helper still violates the exactly-one-function contract",
    )

    provider.response = json.dumps(
        {
            "code": "int expected(void) { return 0; }\nint injected_global;",
            "signature": "int expected(void)",
            "defines": [],
            "structs": [],
        }
    )
    check(
        analyzer.rewrite_function(original, "expected") is None,
        "a rewrite cannot append a global declaration after the function",
    )

    provider.response = json.dumps(
        {
            "code": "// @generated\nint expected(void) { return 0; }",
            "signature": "int expected(void)",
            "defines": [],
            "structs": [],
        }
    )
    check(
        analyzer.rewrite_function(original, "expected") is None,
        "a rewrite carrying a scanner-exclusion marker is rejected",
    )

    provider.response = json.dumps(
        {
            "code": "int expected(void) { return 0; }\n/* autogenerated */",
            "signature": "int expected(void)",
            "defines": [],
            "structs": [],
        }
    )
    check(
        analyzer.rewrite_function(original, "expected") is None,
        "a trailing scanner-exclusion marker cannot hide after the function",
    )

    provider.response = json.dumps(
        {
            "code": "int expected(void) { return 0; }",
            "signature": "#define MODEL_PROTOTYPE 1\nint expected(void)",
            "defines": [],
            "structs": [],
        }
    )
    check(
        analyzer.rewrite_function(original, "expected") is None,
        "a directive-prefixed string is not accepted as a standalone prototype",
    )

    provider.response = json.dumps(
        {
            "code": "/* Returns zero. */\nint expected(void) { return 0; }",
            "signature": "int expected(void)",
            "defines": ["#define OK 1"],
            "structs": [],
        }
    )
    accepted = analyzer.rewrite_function(original, "expected")
    check(
        accepted is not None and accepted["signature"] == "int expected(void)",
        "one correctly named definition and prototype is accepted",
        f"got {accepted}",
    )


def test_model_verification_is_lazy():
    """Commands that never call the model must not pay for a round-trip."""
    print("\nLazy model verification")
    from clawmark.llm.analyzer import AIAnalyzer

    calls = []

    class RecordingProvider:
        def chat(self, **kwargs):
            calls.append(kwargs)
            return "ok"

    analyzer = AIAnalyzer(model_name="test-model", provider=RecordingProvider())
    check(not calls, "constructing the analyzer probes nothing")
    check(analyzer.is_available, "the model reports available on first use")
    check(
        len(calls) == 0, "availability checks make no paid probe", f"got {len(calls)}"
    )
    analyzer.is_available
    check(len(calls) == 0, "repeated checks remain free", f"got {len(calls)}")


def test_cli_providers_disable_tool_use():
    """claude and codex are agentic coding tools; used here they must not act.

    Without these flags, analyzing a binary could let the CLI edit the ClawMark
    checkout it was launched from.
    """
    print("\nCLI provider tool isolation")

    captured = {}

    def fake_run(self, argv, prompt):
        captured["argv"] = argv
        captured["prompt"] = prompt
        raise _StopBeforeSubprocess()

    original_run = llm_provider.LocalCliProvider._run
    original_which = llm_provider.shutil.which
    llm_provider.LocalCliProvider._run = fake_run
    llm_provider.shutil.which = lambda name: f"/usr/bin/{name}"
    try:
        schema = {"type": "object", "properties": {"x": {"type": "integer"}}}
        response_format = {"type": "json_schema", "json_schema": schema}
        messages = [
            {"role": "system", "content": "SYSTEM_MARKER"},
            {"role": "user", "content": "USER_MARKER"},
        ]

        for provider, required_flags, model in (
            (
                llm_provider.ClaudeCodeProvider(),
                [
                    "-p",
                    "--tools",
                    "--disallowedTools",
                    "--output-format",
                    "--json-schema",
                ],
                "fable",
            ),
            (
                llm_provider.CodexProvider(),
                ["exec", "--sandbox", "--output-schema", "--output-last-message"],
                "gpt-5.1",
            ),
        ):
            name = type(provider).__name__
            captured.clear()
            try:
                provider.chat(
                    messages=messages, model=model, response_format=response_format
                )
            except _StopBeforeSubprocess:
                pass

            argv = captured.get("argv", [])
            for flag in required_flags:
                check(flag in argv, f"{name} passes {flag}")

            if name == "ClaudeCodeProvider":
                idx = argv.index("--tools")
                check(
                    argv[idx + 1] == "",
                    "ClaudeCodeProvider removes built-in tools",
                    f"got {argv[idx + 1]!r}",
                )
                check(
                    argv[argv.index("--disallowedTools") + 1] == "mcp__*",
                    "ClaudeCodeProvider also removes MCP tools",
                )
            else:
                idx = argv.index("--sandbox")
                check(
                    argv[idx + 1] == "read-only",
                    "CodexProvider sandboxes to read-only",
                    f"got {argv[idx + 1]!r}",
                )

            check(model in argv, f"{name} forwards the requested model")
            check(
                "SYSTEM_MARKER" in captured.get("prompt", "")
                and "USER_MARKER" in captured.get("prompt", ""),
                f"{name} sends the prompt on stdin, not argv",
            )
            check(
                not any("USER_MARKER" in a for a in argv),
                f"{name} keeps the prompt out of argv (command-line length limits)",
            )
    finally:
        llm_provider.LocalCliProvider._run = original_run
        llm_provider.shutil.which = original_which


def test_cli_providers_run_outside_the_repo():
    """Both CLIs absorb project context from their working directory.

    Run inside ClawMark's own checkout, every call would carry AGENT.md and git
    state as context -- wasted tokens across hundreds of calls, and a chance the
    model follows ClawMark's instructions rather than rewriting the C it was given.
    """
    print("\nCLI provider working-directory isolation")

    original_which = llm_provider.shutil.which
    original_run = llm_provider.subprocess.run
    seen = {}

    class FakeCompleted:
        returncode = 0
        stdout = '{"is_error": false, "result": "ok"}'
        stderr = ""

    def fake_subprocess_run(argv, **kwargs):
        seen["cwd"] = kwargs.get("cwd")
        return FakeCompleted()

    llm_provider.shutil.which = lambda name: f"/usr/bin/{name}"
    llm_provider.subprocess.run = fake_subprocess_run
    try:
        provider = llm_provider.ClaudeCodeProvider()
        provider.chat(messages=[{"role": "user", "content": "x"}], model="fable")
        cwd = seen.get("cwd")
        check(cwd is not None, "the subprocess is given an explicit cwd")
        check(
            cwd == provider._workspace.name,
            "the cwd is the provider's isolated scratch directory",
            f"got {cwd!r}",
        )
        check(
            not os.path.samefile(cwd, os.getcwd()),
            "the cwd is not the ClawMark checkout",
            f"got {cwd!r}",
        )
        check(
            not os.listdir(cwd),
            "the scratch directory is empty, so no project context is picked up",
        )
    finally:
        llm_provider.shutil.which = original_which
        llm_provider.subprocess.run = original_run


def test_cli_provider_response_parsing():
    print("\nCLI provider response handling")

    check(
        llm_provider.strip_json_fences('```json\n{"a": 1}\n```') == '{"a": 1}',
        "fenced JSON is unwrapped",
    )
    check(
        llm_provider.strip_json_fences('{"a": 1}') == '{"a": 1}',
        "unfenced JSON is left alone",
    )

    nested = {"json_schema": {"name": "r", "schema": {"type": "object"}}}
    check(
        llm_provider.LocalCliProvider.extract_schema(nested) == {"type": "object"},
        "an OpenAI-style nested schema is unwrapped",
    )
    bare = {"type": "json_schema", "json_schema": {"type": "object"}}
    check(
        llm_provider.LocalCliProvider.extract_schema(bare) == {"type": "object"},
        "a bare schema is passed through",
    )
    check(
        llm_provider.LocalCliProvider.extract_schema(None) is None,
        "no response_format yields no schema",
    )

    # Claude Code reports failures in-band with exit code 0, so is_error has to
    # be checked or a failed call looks like a successful empty one.
    original_run = llm_provider.LocalCliProvider._run
    original_which = llm_provider.shutil.which
    llm_provider.shutil.which = lambda name: f"/usr/bin/{name}"
    try:

        class FakeResult:
            def __init__(self, stdout):
                self.stdout = stdout

        payload = {
            "is_error": False,
            "result": '{"num": 7}',
            "structured_output": {"num": 7},
            "total_cost_usd": 0.25,
        }
        llm_provider.LocalCliProvider._run = lambda self, argv, prompt: FakeResult(
            json.dumps(payload)
        )
        provider = llm_provider.ClaudeCodeProvider()
        out = provider.chat(
            messages=[{"role": "user", "content": "x"}],
            model="fable",
            response_format={"type": "json_schema", "json_schema": {"type": "object"}},
        )
        check(json.loads(out) == {"num": 7}, "structured_output is preferred")
        check(provider.total_cost_usd == 0.25, "reported cost is accumulated")

        llm_provider.LocalCliProvider._run = lambda self, argv, prompt: FakeResult(
            json.dumps({"is_error": True, "subtype": "rate_limit", "result": "slow"})
        )
        provider = llm_provider.ClaudeCodeProvider()
        try:
            provider.chat(messages=[{"role": "user", "content": "x"}], model="fable")
            check(False, "an in-band error is raised, not returned as text")
        except RuntimeError as e:
            check("rate_limit" in str(e), "the error surfaces the failure subtype")
    finally:
        llm_provider.LocalCliProvider._run = original_run
        llm_provider.shutil.which = original_which


def test_codex_schema_is_tightened_for_strict_mode():
    """Codex rejects any schema whose objects do not close themselves off.

    ClawMark's schemas are written in the laxer style the other providers
    accept, so without this they fail with HTTP 400 and no rewrite happens.
    """
    print("\nCodex strict-mode schema")
    loose = {
        "type": "object",
        "properties": {
            "code": {"type": "string"},
            "defines": {"type": "array", "items": {"type": "string"}},
            "nested": {
                "type": "object",
                "properties": {"inner": {"type": "string"}},
            },
        },
        "required": ["code"],
    }
    strict = llm_provider.CodexProvider.to_strict_schema(loose)

    check(
        strict["additionalProperties"] is False,
        "the root object is closed",
    )
    check(
        sorted(strict["required"]) == ["code", "defines", "nested"],
        "every property becomes required",
        f"got {strict.get('required')}",
    )
    check(
        strict["properties"]["nested"]["additionalProperties"] is False,
        "nested objects are closed too",
    )
    check(
        loose.get("additionalProperties") is None and loose["required"] == ["code"],
        "the caller's schema is not mutated in place",
    )


def test_parse_errors_are_distinguished_from_type_errors():
    """The whole gate depends on this split being right.

    A parse failure means the scanner silently skips the file. A type error
    does not. Classifying on a bare "expected" swept in argument-count
    mismatches ("expected 4, have 2"), which would make --strict refuse an
    upload over something a scanner handles fine.
    """
    print("\nDiagnostic classification")
    from clawmark.validation import compiler as validator

    blocks_parsing = [
        "expected ';' before numeric constant",
        "expected identifier or '(' before '[' token",
        "expected expression before '^' token",
        "unknown type name 'ushort'",
        "conflicting types for 'main'",
        "#error reconstructed source is unusable",
        'invalid suffix "xZZ" on integer constant',
    ]
    tolerable = [
        "too few arguments to function 'f'; expected 4, have 2",
        "too many arguments to function 'g'; expected 0, have 3",
        "invalid type argument of unary '*'",
        "assignment to 'int' from 'void *' makes integer from pointer",
    ]
    for message in blocks_parsing:
        check(
            bool(validator._PARSE_ERROR_PATTERNS.search(message)),
            f"treated as parse-blocking: {message[:44]}",
        )
    for message in tolerable:
        check(
            not validator._PARSE_ERROR_PATTERNS.search(message),
            f"treated as tolerable:      {message[:44]}",
        )


def test_validation_fails_closed():
    """Compiler failures and empty projects must never look parseable."""
    print("\nValidation failure handling")
    fatal = validator._parse_diagnostics(
        "src/main.c:1:10: fatal error: missing.h: No such file or directory",
        "/tmp/project",
    )
    check(
        len(fatal) == 1 and fatal[0].blocks_parsing,
        "fatal compiler diagnostics are parse-blocking",
    )

    original_find = validator.find_c_compiler
    original_run = validator.subprocess.run

    class FailedCompiler:
        returncode = 2
        stdout = ""
        stderr = "compiler crashed without a source diagnostic"

    class TypeErrorCompiler:
        returncode = 1
        stdout = ""
        stderr = "main.c:1:1: error: invalid type argument of unary '*'"

    class MixedCompiler:
        returncode = 1
        stdout = ""
        stderr = (
            "main.c:1:1: error: invalid type argument of unary '*'\n"
            "cc1: fatal error: internal parser failure"
        )

    class LexicalFailureCompiler:
        returncode = 1
        stdout = ""
        stderr = (
            "main.c:1:1: error: #error reconstructed source is unusable\n"
            'main.c:2:1: error: invalid suffix "xZZ" on integer constant'
        )

    validator.find_c_compiler = lambda: "/fake/cc"
    try:
        with tempfile.TemporaryDirectory(prefix="clawmark-empty-") as project_dir:
            empty = validator.validate_project(project_dir)
            check(
                not empty.is_parseable and empty.files_checked == 0,
                "a project with no C sources is not reported parseable",
            )

            source = os.path.join(project_dir, "main.c")
            with open(source, "w", encoding="utf-8") as f:
                f.write("int main(void) { return 0; }\n")
            validator.subprocess.run = lambda *args, **kwargs: FailedCompiler()
            crashed = validator.validate_project(project_dir)
            check(
                not crashed.is_parseable
                and "status 2" in crashed.parse_errors[0].message,
                "an unparsed nonzero compiler exit fails closed",
            )

            seen_timeout = {}

            def timeout_compiler(*args, **kwargs):
                seen_timeout["value"] = kwargs.get("timeout")
                raise validator.subprocess.TimeoutExpired(args[0], kwargs["timeout"])

            validator.subprocess.run = timeout_compiler
            timed_out = validator.validate_project(project_dir)
            check(
                not timed_out.is_parseable
                and "timed out" in timed_out.parse_errors[0].message,
                "a compiler timeout becomes a blocking diagnostic",
            )
            check(
                seen_timeout["value"] == validator._COMPILER_TIMEOUT_SECONDS,
                "compiler validation always carries a bounded timeout",
            )

            def unavailable_compiler(*args, **kwargs):
                raise OSError("cannot spawn")

            validator.subprocess.run = unavailable_compiler
            unavailable = validator.validate_project(project_dir)
            check(
                not unavailable.is_parseable
                and "could not be run" in unavailable.parse_errors[0].message,
                "a compiler launch failure cannot report a clean project",
            )

            validator.subprocess.run = lambda *args, **kwargs: TypeErrorCompiler()
            typed = validator.validate_project(project_dir)
            check(
                typed.is_parseable
                and len(typed.type_errors) == 1
                and not typed.parse_errors,
                "a nonzero exit with a parsed type-only diagnostic remains usable",
            )

            validator.subprocess.run = lambda *args, **kwargs: LexicalFailureCompiler()
            lexical = validator.validate_project(project_dir)
            check(
                not lexical.is_parseable and len(lexical.parse_errors) == 2,
                "#error and invalid integer tokens block validation end to end",
                f"got {lexical.diagnostics}",
            )

            validator.subprocess.run = lambda *args, **kwargs: MixedCompiler()
            mixed = validator.validate_project(project_dir)
            check(
                not mixed.is_parseable
                and "unparsed error diagnostic" in mixed.parse_errors[0].message,
                "a parsed type error cannot hide a second unparsed fatal error",
            )

            windows_path = validator._parse_diagnostics(
                r"C:\work\src\main.c:7: fatal error: missing.h: not found",
                project_dir,
            )
            check(
                len(windows_path) == 1
                and windows_path[0]
                .file.replace("\\", "/")
                .endswith("C:/work/src/main.c"),
                "Windows-drive diagnostics are retained across host platforms",
                f"got {windows_path}",
            )
    finally:
        validator.find_c_compiler = original_find
        validator.subprocess.run = original_run


def test_radare_json_is_normalized_at_the_boundary():
    """Malformed r2 JSON must not corrupt names, offsets, or list consumers."""
    print("\nRadare2 boundary normalization")

    class FakeR2:
        def __init__(self):
            self.values = {}
            self.commands = []
            self.command_values = {}

        def cmdj(self, command):
            return self.values.get(command)

        def cmd(self, command):
            self.commands.append(command)
            return self.command_values.get(command, "")

    fake = FakeR2()
    analyzer = radare_analyzer.RadareAnalyzer()
    analyzer.r2 = fake
    fake.values["aflj"] = [
        {"name": "main", "offset": "0x1000", "size": "24"},
        {"name": "duplicate", "offset": 0x2000, "size": 12},
        {"name": "duplicate", "offset": 0x3000, "size": 13},
        {"name": "bad", "offset": "not-an-address"},
        "not-an-object",
    ]
    functions = analyzer.get_functions_list()
    check(len(functions) == 3, "malformed function entries are skipped individually")
    check(
        len({item["name"] for item in functions}) == 3
        and functions[2]["original_name"] == "duplicate",
        "duplicate symbols receive stable unique keys without losing provenance",
        f"got {functions}",
    )
    check(
        functions[0]["address"] == "0x1000" and functions[0]["size"] == 24,
        "integer-like r2 fields are normalized once",
        f"got {functions[0]}",
    )

    fake.values["iij"] = {"name": "printf"}
    check(analyzer.get_imports() == [], "a non-list import result fails closed")
    fake.values["izj"] = [
        {"string": "hello", "vaddr": "0x4000", "length": "5"},
        {"string": 7, "vaddr": 0x5000},
        {"string": "bad address", "vaddr": "nope"},
    ]
    strings = analyzer.get_strings()
    check(
        strings == [{"string": "hello", "vaddr": 0x4000, "length": 5, "section": ""}],
        "malformed string records cannot leak into C generation",
        f"got {strings}",
    )
    analyzer.disassemble_function("0x1000; !echo injected")
    check(
        fake.commands == [],
        "an invalid seek expression is rejected before reaching r2",
        f"backend received {fake.commands}",
    )
    fake.commands.clear()
    fake.command_values["p8 2"] = "aa"
    check(
        analyzer.read_bytes_at("0x1000", 2) == "",
        "a truncated byte read is never represented as a complete data object",
    )
    fake.command_values["p8 2"] = "aabb"
    check(
        analyzer.read_bytes_at("0x1000", 2) == "aabb",
        "an exact-length byte read is accepted",
    )

    fake.command_values["pdg"] = {"code": "not text"}
    fake.command_values["pdd"] = "int recovered(void) { return 0; }"
    check(
        analyzer.decompile_function("0x1000") == "int recovered(void) { return 0; }"
        and analyzer.active_decompiler == "pdd",
        "auto decompilation skips a non-string backend response",
    )
    fake.command_values["pdc"] = ["not", "text"]
    check(
        analyzer.decompile_function("0x1000", decompiler="pdc") == "",
        "forced decompilation fails closed on a non-string response",
    )

    reconstruction = reconstructor.Reconstructor(analyzer, None)
    check(
        reconstruction._extract_data_objects(
            [{"name": "obj.table", "vaddr": 0x5000, "size": 4}],
            [{"name": ".data", "vaddr": 0x5000, "vsize": 0x100}],
        )
        == [],
        "a failed data-byte read does not fabricate a zero-filled object",
    )


def test_grouping_and_rename_conflicts_are_deterministic():
    print("\nDeterministic grouping and symbol allocation")
    decompiled = {
        "a-b": {"address": "0x10"},
        "a_one": {"address": "0x11"},
        "a_two": {"address": "0x12"},
        "a_b": {"address": "0x20"},
        "b_one": {"address": "0x21"},
        "b_two": {"address": "0x22"},
    }
    call_graph = {
        "a-b": ["a_one"],
        "a_one": ["a_two"],
        "a_b": ["b_one"],
        "b_one": ["b_two"],
    }
    rename_map = RenameMap()
    writer = ProjectWriter("unused", {"file_name": "sample"})
    first = writer.compute_groups(decompiled, call_graph, rename_map)
    second = writer.compute_groups(decompiled, call_graph, rename_map)
    check(first == second, "source grouping is stable across repeated runs")
    check(
        len(first) == 2
        and len(set(first)) == 2
        and set().union(*map(set, first.values())) == set(decompiled),
        "sanitized filename collisions do not overwrite a component",
        f"got {first}",
    )

    rename_map.set_imports(["sym.imp.printf"])
    rename_map.add_function_rename("fcn.1000", "printf")
    rename_map.resolve_conflicts()
    check(
        rename_map.function_renames["fcn.1000"] != "printf",
        "an internal function cannot take an imported symbol's name",
        f"got {rename_map.function_renames}",
    )

    simultaneous = RenameMap()
    simultaneous.add_function_rename("foo", "bar")
    simultaneous.add_function_rename("bar", "baz")
    simultaneous.resolve_conflicts()
    check(
        simultaneous.apply_function_renames("foo(); bar();") == "bar(); baz();",
        "function renames are simultaneous rather than cascading",
    )
    simultaneous.add_variable_renames("f", {"var_1": "var_2", "var_2": "var_1"})
    check(
        simultaneous.apply_variable_renames("var_1 = var_2;", "f") == "var_2 = var_1;",
        "variable swaps are simultaneous rather than destructive",
    )

    identities = RenameMap()
    identities.reserve_function_names(["sym.foo", "sym.foo__at_00002000"])
    first_code = reconstructor.canonicalize_function_definition(
        "/* { in a comment } */\nint foo(void) { return 1; }",
        identities.default_function_name("sym.foo"),
    )
    second_code = reconstructor.canonicalize_function_definition(
        "int foo(void) { return 2; }",
        identities.default_function_name("sym.foo__at_00002000"),
    )
    identities.add_function_rename("sym.foo", "first_handler", renamed_by_ai=True)
    identities.add_function_rename(
        "sym.foo__at_00002000", "second_handler", renamed_by_ai=True
    )
    identities.resolve_conflicts()
    emitted = [
        identities.apply_function_renames(first_code),
        identities.apply_function_renames(second_code),
    ]
    check(
        "first_handler(void)" in emitted[0] and "second_handler(void)" in emitted[1],
        "duplicate raw symbols retain two address-backed definitions",
        f"got {emitted}",
    )

    attributed = reconstructor.canonicalize_function_definition(
        "int raw_handler(void) __attribute__((noinline))\n{\n    return 0;\n}",
        "func_00003000",
    )
    check(
        "func_00003000(void) __attribute__((noinline))" in attributed
        and "raw_handler(void)" not in attributed,
        "canonicalization finds a function name before a trailing GNU attribute",
        f"got {attributed!r}",
    )
    function_pointer_return = reconstructor.canonicalize_function_definition(
        "int (*raw_factory(void))(int)\n{\n    return 0;\n}",
        "func_00004000",
    )
    check(
        "(*func_00004000(void))(int)" in function_pointer_return
        and "raw_factory(void)" not in function_pointer_return,
        "canonicalization handles a function returning a function pointer",
        f"got {function_pointer_return!r}",
    )

    alias_functions = [
        {
            "name": "duplicate",
            "original_name": "sym.duplicate",
            "address": "0x1000",
        },
        {
            "name": "duplicate__at_00002000",
            "original_name": "sym.duplicate",
            "address": "0x2000",
        },
        {"name": "caller_one", "original_name": "caller_one", "address": "0x3000"},
        {
            "name": "caller_both",
            "original_name": "caller_both",
            "address": "0x4000",
        },
    ]
    alias_decompiled = {
        "duplicate": {"code": "int duplicate(void) { return 1; }"},
        "duplicate__at_00002000": {"code": "int duplicate(void) { return 2; }"},
        "caller_one": {"code": "int caller_one(void) { return duplicate(); }"},
        "caller_both": {"code": "int caller_both(void) { return duplicate(); }"},
    }
    aliases = RenameMap()
    aliases.reserve_function_names(alias_decompiled, alias_functions)
    first_default = aliases.default_function_name("duplicate")
    second_default = aliases.default_function_name("duplicate__at_00002000")
    check(
        first_default.endswith("__at_00001000")
        and second_default.endswith("__at_00002000")
        and first_default != second_default,
        "duplicate original aliases receive address-backed default identities",
        f"got {first_default!r}, {second_default!r}",
    )
    reconstructor.Reconstructor._resolve_ambiguous_call_sites(
        alias_decompiled,
        {
            "caller_one": ["duplicate__at_00002000"],
            "caller_both": ["duplicate", "duplicate__at_00002000"],
        },
        alias_functions,
        aliases,
    )
    reconstructor.Reconstructor._backfill_renames(alias_decompiled, aliases)
    one_target = aliases.apply_function_renames(alias_decompiled["caller_one"]["code"])
    both_targets = aliases.apply_function_renames(
        alias_decompiled["caller_both"]["code"]
    )
    check(
        f"{second_default}()" in one_target,
        "a caller with one graph target resolves to that exact duplicate",
        f"got {one_target!r}",
    )
    check(
        "duplicate()" in both_targets
        and f"{first_default}()" not in both_targets
        and f"{second_default}()" not in both_targets,
        "a caller reaching both duplicate aliases stays unresolved, never first-wins",
        f"got {both_targets!r}",
    )

    priority = RenameMap()
    priority.reserve_function_names(["fcn.1000", "sym.main"])
    priority.add_function_rename("fcn.1000", "main", renamed_by_ai=True)
    priority.add_function_rename("sym.main", priority.default_function_name("sym.main"))
    priority.resolve_conflicts()
    check(
        priority.function_renames["sym.main"] == "main"
        and priority.function_renames["fcn.1000"] != "main",
        "an AI suggestion cannot steal a meaningful recovered name",
        f"got {priority.function_renames}",
    )

    strings = [{"string": "password", "vaddr": 1}]
    objects = [{"name": "str_password", "size": 4}]
    allocated = ProjectWriter.allocate_global_identifiers(strings, objects)
    check(
        len(allocated) == 2 and strings[0]["c_name"] != objects[0]["c_name"],
        "strings and data objects share one collision-free namespace",
        f"got {strings}, {objects}",
    )

    global_names = RenameMap()
    global_names.set_imports(["sym.imp.printf"])
    global_names.reserve_function_names(["worker"])
    colliding_objects = [
        {"name": "printf", "original_name": "sym.printf", "size": 4},
        {"name": "worker", "original_name": "sym.worker", "size": 4},
    ]
    object_aliases = ProjectWriter.allocate_global_identifiers(
        [], colliding_objects, reserved=global_names.reserved_identifiers
    )
    global_names.add_global_renames(object_aliases)
    rewritten_objects = global_names.apply_global_renames(
        'printf("message"); return printf[0] + worker[0];'
    )
    check(
        colliding_objects[0]["c_name"] != "printf"
        and colliding_objects[1]["c_name"] != "worker"
        and f"{colliding_objects[0]['c_name']}[0]" in rewritten_objects
        and f"{colliding_objects[1]['c_name']}[0]" in rewritten_objects
        and 'printf("message")' in rewritten_objects,
        "global collisions rewrite object references without stealing an import call",
        f"got {rewritten_objects!r}, objects={colliding_objects}",
    )


def test_function_analysis_persistence_is_atomic():
    """A resume marker must never outlive a failed child-vulnerability insert."""
    print("\nAtomic function analysis persistence")
    with tempfile.TemporaryDirectory(prefix="clawmark-db-") as root:
        store = database.BinaryDatabase(os.path.join(root, "analysis.db"))
        try:
            binary_id = store.add_binary(
                os.path.join(root, "sample.bin"),
                {
                    "file_name": "sample.bin",
                    "file_size": 1,
                    "file_hash": "hash",
                    "architecture": "x86",
                    "format": "elf",
                },
            )
            function = {
                "name": "parse_record",
                "address": "0x1000",
                "size": 16,
                "disassembly": "ret",
                "purpose": "test",
                "ai_analysis": "test",
                "confidence": 1.0,
            }
            valid_vulnerability = {
                "type": "buffer_overflow",
                "severity": "HIGH",
                "description": "unbounded copy",
                "recommendation": "bound the copy",
                "confidence": 0.9,
            }
            try:
                store.add_function_analysis(
                    binary_id,
                    function,
                    [valid_vulnerability, {"type": None, "severity": "LOW"}],
                )
                check(False, "an invalid child finding aborts the analysis transaction")
            except Exception:
                check(True, "an invalid child finding aborts the analysis transaction")

            function_count = len(store.get_functions_by_binary(binary_id))
            vulnerability_count = store._conn.execute(
                "SELECT COUNT(*) FROM vulnerabilities"
            ).fetchone()[0]
            check(
                function_count == 0 and vulnerability_count == 0,
                "a failed child insert rolls back both function and prior child rows",
                f"functions={function_count}, vulnerabilities={vulnerability_count}",
            )

            function_id = store.add_function_analysis(
                binary_id, function, [valid_vulnerability]
            )
            stored_functions = store.get_functions_by_binary(binary_id)
            stored_findings = store._conn.execute(
                "SELECT function_id, vulnerability_type FROM vulnerabilities"
            ).fetchall()
            check(
                len(stored_functions) == 1
                and json.loads(stored_functions[0]["security_vulnerabilities"])
                == [valid_vulnerability]
                and stored_findings == [(function_id, "buffer_overflow")],
                "one atomic call commits a matching function row and child findings",
                f"functions={stored_functions}, findings={stored_findings}",
            )
        finally:
            store.close()


def test_destructive_and_upload_boundaries_fail_closed():
    print("\nDestructive and upload boundaries")
    with tempfile.TemporaryDirectory(prefix="clawmark-boundary-") as root:
        binary = os.path.join(root, "input.bin")
        with open(binary, "wb") as f:
            f.write(b"not executed")

        def expect_packaging_error(project_dir, description):
            try:
                zeropath_client.package_project(project_dir, "sample")
                check(False, description)
            except zeropath_client.PackagingError:
                check(True, description)

        captured_git = {}

        class SuccessfulGit:
            returncode = 0
            stdout = ""
            stderr = ""

        original_git_run = zeropath_client.subprocess.run
        poisoned_git_environment = {
            key: os.environ.get(key)
            for key in (
                *zeropath_client._GIT_ENVIRONMENT_KEYS_TO_CLEAR,
                "GIT_CONFIG_KEY_0",
                "GIT_CONFIG_VALUE_0",
            )
        }
        try:
            for key in poisoned_git_environment:
                os.environ[key] = "attacker-controlled"

            def capture_git(argv, **kwargs):
                captured_git["argv"] = argv
                captured_git["env"] = kwargs["env"]
                return SuccessfulGit()

            zeropath_client.subprocess.run = capture_git
            zeropath_client._run_git(["status"], cwd=root)
        finally:
            zeropath_client.subprocess.run = original_git_run
            for key, prior in poisoned_git_environment.items():
                if prior is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = prior

        isolated_env = captured_git["env"]
        check(
            all(
                key not in isolated_env
                for key in zeropath_client._GIT_ENVIRONMENT_KEYS_TO_CLEAR
            )
            and "GIT_CONFIG_KEY_0" not in isolated_env
            and "GIT_CONFIG_VALUE_0" not in isolated_env,
            "Git packaging strips ambient repository and config redirection",
        )
        check(
            isolated_env.get("GIT_CONFIG_NOSYSTEM") == "1"
            and isolated_env.get("GIT_CONFIG_GLOBAL") == os.devnull
            and isolated_env.get("GIT_CONFIG_SYSTEM") == os.devnull
            and f"core.hooksPath={os.devnull}" in captured_git["argv"],
            "Git packaging disables global/system config and repository hooks",
        )

        check(
            reconstructor._unsafe_force_output_reason(binary, root) is not None,
            "--force cannot delete a directory containing the input binary",
        )
        check(
            reconstructor._unsafe_force_output_reason(binary, os.getcwd()) is not None,
            "--force cannot delete the working tree",
        )
        check(
            reconstructor._unsafe_force_output_reason(
                binary, os.path.join(root, "safe-output")
            )
            is None,
            "a dedicated sibling output directory remains allowed",
        )

        linked_output = os.path.join(root, "linked-output")
        os.mkdir(linked_output)
        input_link = os.path.join(linked_output, "input-link")
        os.symlink(binary, input_link)
        check(
            reconstructor._unsafe_force_output_reason(input_link, linked_output)
            is not None,
            "--force checks the lexical input path before deleting a symlink",
        )

        empty_project = os.path.join(root, "empty-project")
        os.mkdir(empty_project)
        try:
            zeropath_client.package_project(empty_project, "sample")
            check(False, "an empty reconstruction is never packaged")
        except zeropath_client.PackagingError:
            check(True, "an empty reconstruction is never packaged")
        check(
            os.listdir(empty_project) == [],
            "package validation does not mutate an invalid empty project",
        )

        header_only = os.path.join(root, "header-only")
        os.mkdir(header_only)
        with open(os.path.join(header_only, "only.h"), "w", encoding="utf-8") as f:
            f.write("int declaration_only(void);\n")
        try:
            zeropath_client.package_project(header_only, "sample")
            check(False, "a header-only tree is not treated as a scan target")
        except zeropath_client.PackagingError:
            check(True, "a header-only tree is not treated as a scan target")

        marked_project = os.path.join(root, "marked-project")
        os.mkdir(marked_project)
        with open(os.path.join(marked_project, "main.c"), "w", encoding="utf-8") as f:
            f.write("/* @generated */\nint main(void) { return 0; }\n")
        try:
            zeropath_client.package_project(marked_project, "sample")
            check(False, "scanner-excluded source markers block packaging")
        except zeropath_client.PackagingError:
            check(True, "scanner-excluded source markers block packaging")

        linked_project = os.path.join(root, "linked-project")
        os.mkdir(linked_project)
        external_source = os.path.join(root, "external.c")
        with open(external_source, "w", encoding="utf-8") as f:
            f.write("int main(void) { return 0; }\n")
        os.symlink(external_source, os.path.join(linked_project, "main.c"))
        try:
            zeropath_client.package_project(linked_project, "sample")
            check(False, "a source symlink cannot substitute uncommitted content")
        except zeropath_client.PackagingError:
            check(True, "a source symlink cannot substitute uncommitted content")

        root_target = os.path.join(root, "root-target")
        os.mkdir(root_target)
        with open(os.path.join(root_target, "main.c"), "w", encoding="utf-8") as f:
            f.write("int main(void) { return 0; }\n")
        root_link = os.path.join(root, "root-link")
        os.symlink(root_target, root_link)
        expect_packaging_error(
            root_link, "the project root itself cannot be a symbolic link"
        )
        check(
            not os.path.exists(os.path.join(root_target, "README.md")),
            "root-symlink rejection happens before metadata is written",
        )

        for metadata_name in ("README.md", ".gitignore"):
            metadata_project = os.path.join(
                root, f"linked-{metadata_name.replace('.', '')}"
            )
            os.mkdir(metadata_project)
            with open(
                os.path.join(metadata_project, "main.c"), "w", encoding="utf-8"
            ) as f:
                f.write("int main(void) { return 0; }\n")
            external_metadata = os.path.join(
                root, f"external-{metadata_name.replace('.', '')}.txt"
            )
            with open(external_metadata, "w", encoding="utf-8") as f:
                f.write("sentinel")
            os.symlink(external_metadata, os.path.join(metadata_project, metadata_name))
            expect_packaging_error(
                metadata_project,
                f"a preexisting {metadata_name} symlink is rejected",
            )
            with open(external_metadata, encoding="utf-8") as f:
                check(
                    f.read() == "sentinel",
                    f"rejecting {metadata_name} cannot overwrite its symlink target",
                )

        existing_repository = os.path.join(root, "existing-repository")
        os.mkdir(existing_repository)
        os.mkdir(os.path.join(existing_repository, ".git"))
        with open(
            os.path.join(existing_repository, "main.c"), "w", encoding="utf-8"
        ) as f:
            f.write("int main(void) { return 0; }\n")
        expect_packaging_error(
            existing_repository,
            "a preexisting .git entry is rejected instead of being repurposed",
        )
        check(
            not os.path.exists(os.path.join(existing_repository, "README.md")),
            "preexisting-repository rejection happens before metadata mutation",
        )

        nested_excluded = os.path.join(root, "nested-excluded")
        os.mkdir(nested_excluded)
        os.mkdir(os.path.join(nested_excluded, "vendor"))
        with open(
            os.path.join(nested_excluded, "vendor", "main.c"),
            "w",
            encoding="utf-8",
        ) as f:
            f.write("int main(void) { return 0; }\n")
        try:
            zeropath_client.package_project(nested_excluded, "sample")
            check(False, "source only under an excluded subtree is rejected")
        except zeropath_client.PackagingError:
            check(True, "source only under an excluded subtree is rejected")

        hidden_excluded = os.path.join(root, "hidden-excluded")
        os.mkdir(hidden_excluded)
        os.mkdir(os.path.join(hidden_excluded, "vendor"))
        with open(os.path.join(hidden_excluded, "main.c"), "w", encoding="utf-8") as f:
            f.write("int main(void) { return 0; }\n")
        for hidden_name in ("hidden.c", "hidden.H"):
            with open(
                os.path.join(hidden_excluded, "vendor", hidden_name),
                "w",
                encoding="utf-8",
            ) as f:
                f.write("int hidden(void);\n")
        expect_packaging_error(
            hidden_excluded,
            "C or header content hidden under an excluded subtree is rejected",
        )

        whitespace_project = os.path.join(root, "whitespace-project")
        os.mkdir(whitespace_project)
        with open(
            os.path.join(whitespace_project, "main.c"), "w", encoding="utf-8"
        ) as f:
            f.write(" \t\r\n\n")
        expect_packaging_error(
            whitespace_project,
            "a whitespace-only .c file is not a scannable reconstruction",
        )

        excluded_root = os.path.join(root, "build")
        os.mkdir(excluded_root)
        with open(os.path.join(excluded_root, "main.c"), "w", encoding="utf-8") as f:
            f.write("int main(void) { return 0; }\n")
        try:
            zeropath_client.package_project(excluded_root, "sample")
            check(False, "a scanner-excluded root directory is rejected")
        except zeropath_client.PackagingError:
            check(True, "a scanner-excluded root directory is rejected")
        check(
            not os.path.exists(os.path.join(excluded_root, ".git")),
            "excluded-root rejection happens before repository mutation",
        )

        sarif_path = os.path.join(root, "result.sarif")
        with open(sarif_path, "w", encoding="utf-8") as f:
            f.write("stale")

        class SuccessfulWithoutOutput:
            returncode = 0
            stdout = "success"
            stderr = ""

        original_require = zeropath_client.require_zeropath_cli
        original_run = zeropath_client.subprocess.run
        zeropath_client.require_zeropath_cli = lambda: "/fake/zeropath"
        zeropath_client.subprocess.run = lambda *args, **kwargs: (
            SuccessfulWithoutOutput()
        )
        try:
            try:
                zeropath_client.scan(empty_project, sarif_path)
                check(False, "a stale SARIF cannot satisfy a new scan")
            except zeropath_client.ScanFailed:
                check(True, "a stale SARIF cannot satisfy a new scan")
            with open(sarif_path, encoding="utf-8") as f:
                check(
                    f.read() == "stale",
                    "a failed scan leaves the caller's prior result untouched",
                )

            def write_invalid_sarif(argv, **kwargs):
                with open(argv[3], "w", encoding="utf-8") as output:
                    output.write("not JSON")
                return SuccessfulWithoutOutput()

            zeropath_client.subprocess.run = write_invalid_sarif
            try:
                zeropath_client.scan(empty_project, sarif_path)
                check(False, "malformed scan output is rejected before publication")
            except zeropath_client.ScanFailed:
                check(True, "malformed scan output is rejected before publication")
            with open(sarif_path, encoding="utf-8") as f:
                check(
                    f.read() == "stale",
                    "malformed SARIF cannot replace a prior valid result",
                )

            def write_malformed_run(argv, **kwargs):
                with open(argv[3], "w", encoding="utf-8") as output:
                    json.dump(
                        {
                            "version": "2.1.0",
                            "runs": [{"tool": {"driver": {"name": ""}}}],
                        },
                        output,
                    )
                return SuccessfulWithoutOutput()

            zeropath_client.subprocess.run = write_malformed_run
            try:
                zeropath_client.scan(empty_project, sarif_path)
                check(False, "a malformed SARIF run is rejected before publication")
            except zeropath_client.ScanFailed:
                check(True, "a malformed SARIF run is rejected before publication")
            with open(sarif_path, encoding="utf-8") as f:
                check(
                    f.read() == "stale",
                    "a malformed SARIF run leaves the prior result untouched",
                )

            expected_sarif = {"version": "2.1.0", "runs": []}

            def write_valid_sarif(argv, **kwargs):
                with open(argv[3], "w", encoding="utf-8") as output:
                    json.dump(expected_sarif, output)
                return SuccessfulWithoutOutput()

            zeropath_client.subprocess.run = write_valid_sarif
            published = zeropath_client.scan(empty_project, sarif_path)
            with open(published.sarif_path, encoding="utf-8") as f:
                check(
                    json.load(f) == expected_sarif,
                    "validated SARIF atomically replaces the requested result",
                )
        finally:
            zeropath_client.require_zeropath_cli = original_require
            zeropath_client.subprocess.run = original_run


def test_unused_dependencies_stay_lazy():
    """Raw reconstruction should not require SQLite or model credentials."""
    print("\nLazy command dependencies")
    captured = {}

    class FakeReconstructor:
        def __init__(self, radare, analyzer):
            captured["analyzer"] = analyzer

        def run(self, **kwargs):
            captured["kwargs"] = kwargs
            return True

    original_setup = clawmark.ClawMarkAnalyzer.setup_logging
    original_reconstructor = clawmark.Reconstructor
    clawmark.ClawMarkAnalyzer.setup_logging = lambda self: None
    clawmark.Reconstructor = FakeReconstructor
    try:
        app = clawmark.ClawMarkAnalyzer(db_path="unused.db")
        check(
            app._db is None and app._ai_analyzer is None and app._radare is None,
            "construction itself leaves every command dependency lazy",
        )
        result = app.reconstruct_binary("input.bin", no_rename=True, no_rewrite=True)
        check(result, "raw reconstruction reaches the reconstruction pipeline")
        check(
            app._db is None
            and app._ai_analyzer is None
            and captured["analyzer"] is None,
            "raw reconstruction constructs neither the database nor an AI provider",
        )

        previous_limit = os.environ.get("MAX_FUNCTION_SIZE")
        os.environ["MAX_FUNCTION_SIZE"] = "not-an-integer"
        lazy_app = clawmark.ClawMarkAnalyzer(db_path="unused.db")
        check(
            lazy_app._radare is None and lazy_app._max_function_size is None,
            "irrelevant analysis configuration is not parsed by construction",
        )
        try:
            lazy_app.max_function_size
            check(False, "an invalid size setting is actionable when consumed")
        except ValueError as e:
            check(
                "MAX_FUNCTION_SIZE" in str(e),
                "an invalid size setting is actionable when consumed",
            )
        if previous_limit is None:
            del os.environ["MAX_FUNCTION_SIZE"]
        else:
            os.environ["MAX_FUNCTION_SIZE"] = previous_limit

        captured_function = {}
        captured_findings = []

        class DetailRadare:
            def get_function_details(self, address):
                return {
                    "name": "duplicate",
                    "address": "0xwrong",
                    "size": 12,
                    "disassembly": "ret",
                }

        class StaticAI:
            def analyze_function(self, function_data):
                return {
                    "purpose": "test",
                    "vulnerabilities": [],
                    "ai_analysis": "",
                    "confidence": 1.0,
                }

        class RecordingDB:
            def add_function_analysis(self, binary_id, function_data, vulnerabilities):
                captured_function.update(function_data)
                captured_findings.extend(vulnerabilities)
                return 1

            def add_function(self, binary_id, function_data):
                raise AssertionError("analysis must use the atomic persistence API")

            def add_vulnerability(self, function_id, vulnerability):
                raise AssertionError("analysis must use the atomic persistence API")

        identity_app = clawmark.ClawMarkAnalyzer(db_path="unused.db")
        identity_app.radare = DetailRadare()
        identity_app._ai_analyzer = StaticAI()
        identity_app._db = RecordingDB()
        check(
            identity_app._analyze_single_function(
                1,
                {
                    "name": "duplicate__at_00002000",
                    "address": "0x2000",
                    "size": 12,
                },
            ),
            "a normalized function can be persisted",
        )
        check(
            captured_function.get("name") == "duplicate__at_00002000"
            and captured_function.get("address") == "0x2000",
            "raw detail JSON cannot overwrite canonical identity or address",
            f"got {captured_function}",
        )
        check(
            captured_findings == [],
            "single-function analysis supplies findings to the atomic persistence API",
            f"got {captured_findings}",
        )

        class EmptyListDB:
            def list_binaries(self):
                return []

        list_app = clawmark.ClawMarkAnalyzer(db_path="unused.db")
        list_app._db = EmptyListDB()
        check(
            list_app.list_analyzed_binaries() is True,
            "listing an empty database is a successful command",
        )

        class BrokenListDB:
            def list_binaries(self):
                raise RuntimeError("database unavailable")

        list_app._db = BrokenListDB()
        try:
            list_app.list_analyzed_binaries()
            check(False, "a list database failure propagates to the CLI boundary")
        except RuntimeError as error:
            check(
                "database unavailable" in str(error),
                "a list database failure propagates to the CLI boundary",
            )

        with tempfile.TemporaryDirectory(prefix="clawmark-resume-") as resume_dir:
            binary_path = os.path.join(resume_dir, "sample.bin")
            with open(binary_path, "wb") as binary:
                binary.write(b"static analysis only")
            digest = clawmark.ClawMarkAnalyzer._file_sha256(binary_path)

            class ResumeRadare:
                def __init__(self):
                    self.closed = False

                def open_binary(self, file_path, deep=False):
                    return True

                def get_binary_info(self, file_path):
                    return {
                        "file_name": "sample.bin",
                        "file_hash": digest,
                        "file_size": 20,
                        "architecture": "x86",
                        "format": "elf",
                    }

                def get_functions_list(self):
                    return [
                        {"name": "first", "address": "0x1", "size": 10},
                        {"name": "second", "address": "0x2", "size": 10},
                    ]

                def close(self):
                    self.closed = True

            class ResumeDB:
                def __init__(self):
                    self.statuses = []
                    self.added_binary = False

                def get_binary_by_path(self, file_path):
                    return {
                        "id": 7,
                        "file_hash": digest,
                        "analysis_status": "partial",
                    }

                def get_functions_by_binary(self, binary_id):
                    return [{"address": "0x1"}]

                def add_binary(self, file_path, binary_info):
                    self.added_binary = True
                    return 7

                def update_analysis_status(self, binary_id, status):
                    self.statuses.append(status)

                def update_main_function(self, binary_id, name):
                    pass

                def update_entry_point(self, binary_id, name):
                    pass

            resume_app = clawmark.ClawMarkAnalyzer(db_path="unused.db")
            resume_db = ResumeDB()
            resume_radare = ResumeRadare()
            analyzed = []
            resume_app._db = resume_db
            resume_app.radare = resume_radare
            resume_app.max_function_size = 100
            resume_app._analyze_single_function = lambda binary_id, func: (
                analyzed.append(func["address"]) or True
            )
            resume_app._display_analysis_summary = lambda binary_id: None
            check(
                resume_app.analyze_binary(binary_path),
                "an unchanged partial analysis can converge to completed",
            )
            check(
                analyzed == ["0x2"]
                and not resume_db.added_binary
                and resume_db.statuses[-1] == "completed"
                and resume_radare.closed,
                "resume keeps prior rows and analyzes only missing addresses",
                f"analyzed={analyzed}, statuses={resume_db.statuses}",
            )
    finally:
        clawmark.ClawMarkAnalyzer.setup_logging = original_setup
        clawmark.Reconstructor = original_reconstructor


def test_unresolved_call_targets_are_legal_identifiers():
    """Calls to functions that were never decompiled keep radare2's raw name.

    Those get no rename entry, so "fcn.0001da64(x)" reached the output with its
    dot intact. On a large binary that was thousands of parse errors from a
    single cause.
    """
    print("\nUnresolved call targets")
    cleaned = clean_decompiler_output("    fcn.0001da64(x);")
    check("fcn.0001da64" not in cleaned, "the dotted call target is rewritten")
    check(
        "func_0001da64(x);" in cleaned,
        "the call uses the same canonical address name as a definition",
        f"got {cleaned!r}",
    )

    rename_map = RenameMap()
    rename_map.add_function_rename("fcn.0001da64", "parse_record")
    rename_map.resolve_conflicts()
    check(
        "parse_record(x);" in rename_map.apply_function_renames(cleaned),
        "a model rename reaches an already-canonicalized call site",
    )

    # Ghidra returns a register pair as an array type, which C cannot express.
    definition = ProjectWriter._extract_prototype("uchar [16] f(ulong p)\n{\n}", "f")
    check(
        "[16]" not in definition,
        "an array return type is not emitted in a prototype",
        f"got {definition!r}",
    )
    body = clean_decompiler_output("uchar  [16] fcn_0025e238(uint64_t p)")
    check("[16]" not in body, "an array return type is fixed on the definition too")
    local = clean_decompiler_output("    uchar auStack_18 [8];")
    check("[8]" in local, "a genuine local array declaration is untouched")


def test_list_command_exit_status_is_truthful():
    """The command-line status must expose database failures to automation."""
    print("\nList command exit status")
    original_analyzer = clawmark.ClawMarkAnalyzer
    original_load_dotenv = clawmark.load_dotenv
    original_argv = sys.argv
    try:
        clawmark.load_dotenv = lambda *args, **kwargs: None
        for failure, expected_status, description in (
            (None, 0, "a successful list command exits zero"),
            (
                RuntimeError("database unavailable"),
                1,
                "a list database error exits one",
            ),
        ):

            class ListAnalyzer:
                def __init__(self, db_path, hf_token=None):
                    pass

                def list_analyzed_binaries(self):
                    if failure is not None:
                        raise failure
                    return True

            clawmark.ClawMarkAnalyzer = ListAnalyzer
            sys.argv = ["clawmark.py", "list", "--db", "unused.db"]
            try:
                clawmark.main()
                check(False, description)
            except SystemExit as exit_status:
                check(
                    exit_status.code == expected_status,
                    description,
                    f"got {exit_status.code}",
                )
    finally:
        clawmark.ClawMarkAnalyzer = original_analyzer
        clawmark.load_dotenv = original_load_dotenv
        sys.argv = original_argv


def test_refusals_are_not_retried():
    """A refusal is deterministic, so retrying only burns time and quota.

    This matters more than it sounds: refusals cluster on exactly the functions
    that contain the vulnerabilities, which are the ones a scan most needs.
    """
    print("\nRefusal handling")
    from clawmark.llm.analyzer import AIAnalyzer

    attempts = []

    class RefusingProvider:
        def chat(self, **kwargs):
            attempts.append(1)
            raise llm_provider.ProviderRefusal("declined")

    analyzer = AIAnalyzer(model_name="m", provider=RefusingProvider())
    analyzer._verified = True  # skip the availability probe
    try:
        analyzer._call_api(messages=[{"role": "user", "content": "x"}], model="m")
        check(False, "a refusal propagates to the caller")
    except llm_provider.ProviderRefusal:
        check(True, "a refusal propagates to the caller")
    check(
        len(attempts) == 1,
        "a refusal is attempted exactly once, not retried",
        f"got {len(attempts)} attempts",
    )

    # A transient error must still be retried.
    attempts.clear()

    class FlakyProvider:
        def chat(self, **kwargs):
            attempts.append(1)
            raise RuntimeError("connection reset")

    analyzer = AIAnalyzer(model_name="m", provider=FlakyProvider())
    analyzer._verified = True
    analyzer.max_retries = 3
    try:
        analyzer._call_api(messages=[{"role": "user", "content": "x"}], model="m")
    except RuntimeError:
        pass
    check(
        len(attempts) == 3,
        "an ordinary error is still retried",
        f"got {len(attempts)} attempts",
    )


def test_missing_cli_is_actionable():
    print("\nCLI provider discovery")
    original_which = llm_provider.shutil.which
    llm_provider.shutil.which = lambda name: None
    try:
        for cls, hint in (
            (llm_provider.ClaudeCodeProvider, "claude"),
            (llm_provider.CodexProvider, "codex login"),
        ):
            try:
                cls()
                check(False, f"{cls.__name__} raises when its CLI is absent")
            except ValueError as e:
                check(hint in str(e), f"{cls.__name__} names how to sign in")
                check(
                    "AI_CLI_PATH" in str(e),
                    f"{cls.__name__} mentions the path override",
                )
    finally:
        llm_provider.shutil.which = original_which


def test_timeout_defaults_are_per_provider():
    """One global timeout cannot suit both an HTTP call and a CLI subprocess."""
    print("\nTimeout defaults")
    defaults = llm_provider._DEFAULT_TIMEOUTS
    check(defaults["openai"] == 30, "hosted APIs default to 30s")
    check(defaults["ollama"] > defaults["openai"], "ollama gets longer than hosted")
    check(
        defaults["claude-code"] >= 300 and defaults["codex"] >= 300,
        "CLI providers get long enough for startup plus inference",
        f"got {defaults['claude-code']}, {defaults['codex']}",
    )
    for name in llm_provider.CLI_PROVIDERS:
        check(name in llm_provider.SUPPORTED_PROVIDERS, f"{name} is registered")

    previous_retries = os.environ.get("MAX_RETRIES")
    os.environ["MAX_RETRIES"] = "0"
    try:
        try:
            ai_analyzer.AIAnalyzer(model_name="test", provider=object())
            check(False, "a zero retry budget is rejected as misconfiguration")
        except ValueError as e:
            check(
                "MAX_RETRIES" in str(e),
                "a zero retry budget is rejected as misconfiguration",
            )
    finally:
        if previous_retries is None:
            del os.environ["MAX_RETRIES"]
        else:
            os.environ["MAX_RETRIES"] = previous_retries


class _StopBeforeSubprocess(Exception):
    """Signals a test captured the argv it wanted without spawning anything."""


def main():
    failures.clear()
    print("ClawMark reconstruction invariants")
    test_identifiers_are_valid_c()
    test_underscore_prefixed_symbols_are_cleaned()
    test_decompiler_cleanup_preserves_ambiguous_operations()
    test_string_references_are_never_fabricated()
    test_string_escaping()
    test_signature_recovery()
    test_prototype_matches_definition()
    test_libc_is_not_redeclared()
    test_generated_markers_are_absent()
    test_single_file_project_is_self_consistent()
    test_every_function_gets_an_identifier()
    test_recovered_types_dedupe_by_name()
    test_variable_rename_sets_reach_a_fixed_point()
    test_hoisted_definitions_are_not_left_inline()
    test_model_output_is_filtered_before_reaching_c()
    test_adversarial_model_output_is_rejected()
    test_model_verification_is_lazy()
    test_cli_providers_disable_tool_use()
    test_cli_providers_run_outside_the_repo()
    test_cli_provider_response_parsing()
    test_codex_schema_is_tightened_for_strict_mode()
    test_parse_errors_are_distinguished_from_type_errors()
    test_validation_fails_closed()
    test_radare_json_is_normalized_at_the_boundary()
    test_grouping_and_rename_conflicts_are_deterministic()
    test_function_analysis_persistence_is_atomic()
    test_destructive_and_upload_boundaries_fail_closed()
    test_unused_dependencies_stay_lazy()
    test_unresolved_call_targets_are_legal_identifiers()
    test_list_command_exit_status_is_truthful()
    test_refusals_are_not_retried()
    test_missing_cli_is_actionable()
    test_timeout_defaults_are_per_provider()

    print()
    if failures:
        print(f"{len(failures)} check(s) failed:")
        for name in failures:
            print(f"  - {name}")
        return 1
    print("All checks passed.")
    return 0


def load_tests(loader, tests, pattern):
    """Include the invariant suite in the same discovery command as unit tests."""

    def run_invariants():
        if main():
            raise AssertionError("\n".join(failures))

    return unittest.TestSuite([unittest.FunctionTestCase(run_invariants)])


if __name__ == "__main__":
    sys.exit(main())
