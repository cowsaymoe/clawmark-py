#!/usr/bin/env python3
"""Regression tests for the properties reconstructed C has to hold.

These cover the invariants that decide whether a SAST scanner can actually use
ClawMark's output. Each one corresponds to a bug that made the emitted project
unparseable or made it lie about the binary, so a failure here means findings
are being lost or fabricated — not merely that the output looks untidy.

Pure functions only: no radare2, no LLM, no network. Run with
``python test_reconstructor.py``.
"""

import json
import os
import sys

import llm_provider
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
    from ai_analyzer import AIAnalyzer

    kept = AIAnalyzer._keep_type_definitions(
        [
            "struct node { int v; };",
            "const char *gear[255];",  # a declaration, not a type definition
            "enum color { RED };",
            "/* comment */\ntypedef int handle_t;",
            "",
        ]
    )
    check(
        not any("gear" in k for k in kept),
        "a variable declaration is rejected from the types header",
        f"got {kept}",
    )
    check(len(kept) == 3, "genuine type definitions survive", f"got {len(kept)}")

    defines = AIAnalyzer._keep_defines(
        ["#define MAX 10", "MAX = 10", "#define A 1\n#define B 2", "#define OK 1"]
    )
    check(
        defines == ["#define MAX 10", "#define OK 1"],
        "only well-formed single #define lines survive",
        f"got {defines}",
    )


def test_model_verification_is_lazy():
    """Commands that never call the model must not pay for a round-trip."""
    print("\nLazy model verification")
    from ai_analyzer import AIAnalyzer

    calls = []

    class RecordingProvider:
        def chat(self, **kwargs):
            calls.append(kwargs)
            return "ok"

    analyzer = AIAnalyzer(model_name="test-model", provider=RecordingProvider())
    check(not calls, "constructing the analyzer probes nothing")
    check(analyzer.is_available, "the model reports available on first use")
    check(len(calls) == 1, "the probe happens exactly once", f"got {len(calls)}")
    analyzer.is_available
    check(len(calls) == 1, "repeated checks do not re-probe", f"got {len(calls)}")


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
                ["-p", "--allowedTools", "--output-format", "--json-schema"],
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
                idx = argv.index("--allowedTools")
                check(
                    argv[idx + 1] == "",
                    "ClaudeCodeProvider denies every tool",
                    f"got {argv[idx + 1]!r}",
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
    import validator

    blocks_parsing = [
        "expected ';' before numeric constant",
        "expected identifier or '(' before '[' token",
        "expected expression before '^' token",
        "unknown type name 'ushort'",
    ]
    tolerable = [
        "too few arguments to function 'f'; expected 4, have 2",
        "too many arguments to function 'g'; expected 0, have 3",
        "invalid type argument of unary '*'",
        "conflicting types for 'main'",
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


def test_unresolved_call_targets_are_legal_identifiers():
    """Calls to functions that were never decompiled keep radare2's raw name.

    Those get no rename entry, so "fcn.0001da64(x)" reached the output with its
    dot intact. On a large binary that was thousands of parse errors from a
    single cause.
    """
    print("\nUnresolved call targets")
    cleaned = clean_decompiler_output("    fcn.0001da64(x);")
    check("fcn.0001da64" not in cleaned, "the dotted call target is rewritten")
    check("fcn_0001da64(x);" in cleaned, "the address is preserved in the name")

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


def test_refusals_are_not_retried():
    """A refusal is deterministic, so retrying only burns time and quota.

    This matters more than it sounds: refusals cluster on exactly the functions
    that contain the vulnerabilities, which are the ones a scan most needs.
    """
    print("\nRefusal handling")
    from ai_analyzer import AIAnalyzer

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


class _StopBeforeSubprocess(Exception):
    """Signals a test captured the argv it wanted without spawning anything."""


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
    test_recovered_types_dedupe_by_name()
    test_hoisted_definitions_are_not_left_inline()
    test_model_output_is_filtered_before_reaching_c()
    test_model_verification_is_lazy()
    test_cli_providers_disable_tool_use()
    test_cli_providers_run_outside_the_repo()
    test_cli_provider_response_parsing()
    test_codex_schema_is_tightened_for_strict_mode()
    test_parse_errors_are_distinguished_from_type_errors()
    test_unresolved_call_targets_are_legal_identifiers()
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


if __name__ == "__main__":
    sys.exit(main())
