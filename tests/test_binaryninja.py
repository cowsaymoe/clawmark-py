"""GUI bridge contracts, native C export regressions, and opt-in API tests."""

import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import urllib.error
import urllib.request

from clawmark.backends.base import DEFAULT_BACKEND, high_il_present, select_backend
from clawmark.backends.binaryninja import BinaryNinjaBackend
from clawmark.backends.binaryninja_bridge.extract import (
    render_lines,
    signed_comparison_constant,
    structure_declaration,
)
from clawmark.backends.binaryninja_bridge.protocol import PAGE_SIZE, SCHEMA, atomic_json
from clawmark.backends.binaryninja_bridge.protocol import (
    INPUT_POLICY,
    verify_input_copy,
)
from clawmark.inputs import InputCorruptError, input_snapshot
from clawmark.backends.binaryninja_bridge.relay import request
from clawmark.backends.binaryninja_bridge.server import (
    BridgeServer,
    Session,
    validate_options,
)
from clawmark.backends.binaryninja_bridge.setup import install
from clawmark.reconstruction.binaryninja import (
    local_token_bindings,
    normalize_annotations,
    string_token_bindings,
)
from clawmark.reconstruction.symbols import apply_native_source_tokens
from clawmark.reconstruction.writer import ProjectWriter, Reconstructor
from tests.support import FakeBackend
from clawmark.validation.compiler import _PARSE_ERROR_PATTERNS
from clawmark.validation.target import (
    compiler_flags,
    find_clang,
    order_type_declarations,
    type_namespace,
)


class BridgeTests(unittest.TestCase):
    def test_staging_uses_committed_bytes_and_rejects_corrupt_retained_copy(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "input"
            source.write_bytes(b"committed bytes")
            backend = BinaryNinjaBackend(cache_dir=str(root / "cache"))
            backend.shared_dir = root / "shared"
            backend.command = [sys.executable]
            staged_paths = []

            def identity():
                source.write_bytes(b"later original")
                return {
                    "version": "fixture",
                    "analysis_options": {},
                    "analysis_defaults": {},
                    "native_policy": "fixture",
                    "input_policy": INPUT_POLICY,
                }

            def opened(operation, **request):
                self.assertEqual(operation, "open")
                staged = Path(request["source"])
                staged_paths.append(staged)
                self.assertEqual(staged.read_bytes(), b"committed bytes")
                self.assertEqual(
                    request["native_identity"]["input_policy"], INPUT_POLICY
                )
                return {
                    "session": backend.session,
                    "sha256": request["sha256"],
                    "input_verification": request["input_verification"],
                    "native_cache_hit": False,
                    "analysis_seconds": 0,
                    "effective_analysis_settings": {},
                    "binary_info": {},
                    "counts": {"functions": 1},
                }

            with (
                patch.object(backend, "identity", side_effect=identity),
                patch.object(backend, "_rpc", side_effect=opened) as rpc,
                patch.object(
                    backend, "_collection", return_value=[{"name": "fixture"}]
                ),
            ):
                self.assertTrue(backend.open_binary(str(source)))
                staged_paths[0].chmod(0o600)
                staged_paths[0].write_bytes(b"corrupted bytes")
                source.write_bytes(b"committed bytes")
                backend.session = None
                with self.assertRaises(InputCorruptError):
                    backend.open_binary(str(source))
                self.assertEqual(rpc.call_count, 1)
            self.assertEqual(source.read_bytes(), b"later original")

    def test_gui_verification_rejects_changes_and_supports_cancellation(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "input"
            source.write_bytes(b"static fixture")
            with input_snapshot(source) as snapshot:
                record = snapshot.verification_record()
                self.assertEqual(record["policy"], INPUT_POLICY)
                verify_input_copy(snapshot.path, record, 60, lambda: False)
                with self.assertRaises(TimeoutError):
                    verify_input_copy(snapshot.path, record, 60, lambda: True)
                snapshot.path.chmod(0o600)
                snapshot.path.write_bytes(b"corrupt bytes!")
                with self.assertRaisesRegex(ValueError, "digest"):
                    verify_input_copy(snapshot.path, record, 60, lambda: False)

    def test_selection_preserves_default_and_rejects_radare_flags(self):
        self.assertEqual(DEFAULT_BACKEND, "ghidra")
        self.assertEqual(select_backend("binaryninja", None), "binaryninja")
        with self.assertRaisesRegex(ValueError, "radare2"):
            select_backend("binaryninja", "pdg")

    def test_old_evidence_remains_readable_and_new_field_takes_precedence(self):
        self.assertTrue(high_il_present({"high_pcode_present": True}))
        self.assertTrue(high_il_present({"high_il_present": True}))
        self.assertFalse(
            high_il_present({"high_il_present": False, "high_pcode_present": True})
        )

    def test_pages_cannot_silently_truncate_or_repeat(self):
        backend = BinaryNinjaBackend()
        with patch.object(
            backend,
            "_rpc",
            side_effect=[
                {
                    "items": list(range(PAGE_SIZE)),
                    "total": PAGE_SIZE + 1,
                    "next": PAGE_SIZE,
                },
                {"items": ["last"], "total": PAGE_SIZE + 1, "next": None},
            ],
        ) as rpc:
            self.assertEqual(
                len(backend._collection("functions", PAGE_SIZE + 1)), PAGE_SIZE + 1
            )
            self.assertEqual(rpc.call_args.kwargs["offset"], PAGE_SIZE)
        for page in (
            {"items": [], "total": 1, "next": None},
            {"items": [1], "total": 2, "next": None},
            {"items": [1], "total": 1, "next": 0},
        ):
            with (
                self.subTest(page=page),
                patch.object(backend, "_rpc", return_value=page),
            ):
                with self.assertRaises(ValueError):
                    backend._collection("functions", 1)

    def test_metadata_and_bytes_require_the_owned_session(self):
        session = Session()
        session.key = "owner"
        session.facts = {"functions": [1, 2, 3]}
        with self.assertRaisesRegex(ValueError, "session"):
            session.execute(
                {"operation": "facts", "session": "other", "field": "functions"}
            )
        self.assertEqual(
            session.execute(
                {
                    "operation": "facts",
                    "session": "owner",
                    "field": "functions",
                    "limit": 2,
                }
            ),
            {"items": [1, 2], "total": 3, "next": 2},
        )
        with self.assertRaisesRegex(ValueError, "between"):
            session.execute(
                {"operation": "read_bytes", "session": "owner", "size": 65537}
            )

    def test_another_client_cannot_cancel_or_close_the_owner(self):
        session = Session()
        session.key = "owner"
        session.view = Mock()
        session.execute({"operation": "cancel", "session": "other"})
        session.view.abort_analysis.assert_not_called()
        with self.assertRaisesRegex(RuntimeError, "busy"):
            session.execute({"operation": "open", "session": "other"})
        self.assertFalse(session.cancelled.is_set())
        view = session.view
        session.execute({"operation": "cancel", "session": "owner"})
        view.abort_analysis.assert_called_once()
        view.file.close.assert_called_once()
        self.assertIsNone(session.key)

    def test_cancelled_native_job_keeps_ownership_until_it_returns(self):
        session = Session()
        session.key = "owner"
        session.view = Mock()
        session.lock.acquire()
        try:
            session.execute({"operation": "cancel", "session": "owner"})
            self.assertTrue(session.cancelled.is_set())
            session.view.file.close.assert_not_called()
            with self.assertRaisesRegex(RuntimeError, "in progress"):
                session.execute({"operation": "open", "session": "next"})
        finally:
            session.lock.release()
            session.close()

    def test_relay_checks_authentication_and_request_identity(self):
        server = BridgeServer()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                atomic_json(
                    root / "connection.json",
                    {
                        "schema": SCHEMA,
                        "port": server.server_port,
                        "token": server.token,
                    },
                )
                with (
                    patch(
                        "clawmark.backends.binaryninja_bridge.relay.user_directory",
                        return_value=root,
                    ),
                    patch.object(
                        server.session, "execute", return_value={"session": "example"}
                    ),
                ):
                    self.assertEqual(
                        request({"id": 3, "operation": "identity"}),
                        {"id": 3, "result": {"session": "example"}},
                    )
                    invalid = urllib.request.Request(
                        f"http://127.0.0.1:{server.server_port}/clawmark", data=b"{}"
                    )
                    with self.assertRaises(urllib.error.HTTPError) as error:
                        urllib.request.urlopen(invalid, timeout=3)
                    self.assertEqual(error.exception.code, 401)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

    def test_unavailable_bridge_is_actionable_and_does_not_import_native_api(self):
        with (
            tempfile.TemporaryDirectory() as directory,
            patch(
                "clawmark.backends.binaryninja_bridge.relay.user_directory",
                return_value=Path(directory),
            ),
        ):
            with self.assertRaisesRegex(RuntimeError, "clawmark-binaryninja install"):
                request({"id": 1, "operation": "identity"})

    def test_install_refuses_an_unowned_plugin(self):
        with (
            tempfile.TemporaryDirectory() as directory,
            patch(
                "clawmark.backends.binaryninja_bridge.setup.user_directory",
                return_value=Path(directory) / "clawmark",
            ),
        ):
            plugin = install()
            self.assertTrue((plugin / "runtime/server.py").exists())
            self.assertEqual(install(), plugin)
            (plugin / "clawmark-plugin.json").unlink()
            with self.assertRaisesRegex(ValueError, "unrecognized"):
                install()

    def test_settings_reject_unknown_keys_and_wrong_value_types(self):
        settings = Mock()
        settings.contains.side_effect = lambda key: key == "analysis.mode"
        settings.query_property_string.return_value = "string"
        settings.query_property_string_list.return_value = ["full", "basic"]
        validate_options(settings, {"analysis.mode": "full"})
        for options in (
            {"analysis.typo": True},
            {"analysis.mode": True},
            {"analysis.mode": "typo"},
            {"loader.execute": True},
        ):
            with self.subTest(options=options), self.assertRaises(ValueError):
                validate_options(settings, options)


class BinaryNinjaCExportTests(unittest.TestCase):
    def test_token_compaction_preserves_complete_c_and_native_offsets(self):
        def token(kind, text):
            return SimpleNamespace(
                type=SimpleNamespace(name=kind), text=text, value=7, il_expr_index=3
            )

        line = SimpleNamespace(
            address=0x1000,
            tokens=[
                token("IndentationToken", "    "),
                token("LocalVariableToken", "cond:2"),
                token("TextToken", " = "),
                token("IntegerToken", "0x7"),
                token("TextToken", "; /* ❓ */"),
            ],
        )
        code, tokens = render_lines([line])
        self.assertEqual(code, "    cond:2 = 0x7; /* ❓ */\n")
        self.assertEqual(len(tokens), 2)
        for item in tokens:
            self.assertEqual(code[item["start"] : item["end"]], item["text"])
            self.assertEqual(item["site"], "0x1000")
            self.assertEqual(item["expr_index"], 3)

    def compile(self, source):
        compiler = find_clang()
        self.assertIsNotNone(compiler, "Clang is required for native C export tests")
        result = subprocess.run(
            [
                compiler,
                *compiler_flags(
                    {"architecture": "x86_64", "format": "elf", "bits": 64}, clang=True
                ),
                "-x",
                "c",
                "-",
            ],
            input=source,
            text=True,
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_fixed_enum_alias_keeps_width_before_record_definition(self):
        definitions, _ = type_namespace(
            [
                "struct Small { enum State value; };",
                "enum State : uint16_t { Ready = 1 };",
            ],
            [],
        )
        self.compile(
            "#include <stdint.h>\n"
            + "\n".join(order_type_declarations(definitions))
            + '\n_Static_assert(sizeof(struct Small) == 2, "native enum width");'
        )

    def test_anonymous_fixed_enum_cannot_rename_namespace_colons(self):
        definitions, mapping = type_namespace(
            [
                "enum : uint32_t { First = 1 };",
                "enum native::State : uint32_t { Ready = 2 };",
            ],
            [],
        )
        self.assertNotIn(":", mapping)
        self.assertIn("native::State", mapping)
        self.compile(
            "#include <stdint.h>\n" + "\n".join(order_type_declarations(definitions))
        )

    def test_pipeline_does_not_interpret_native_members_as_radare_flags(self):
        backend = FakeBackend(
            {
                "0x1000": "int main(void) { struct R str = {7}; volatile int stack0x8 = 3; stack0x8 = stack0x8; return str.length + stack0x8; }"
            }
        )
        backend.active_decompiler = "binaryninja"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "input.bin"
            binary.write_bytes(b"static fixture")
            with patch.object(
                backend,
                "get_detected_types",
                return_value=["struct R { int length; };"],
            ):
                self.assertTrue(
                    Reconstructor(backend, None).run(
                        str(binary),
                        str(root / "out"),
                        cache_dir=str(root / "cache"),
                        no_rename=True,
                        no_rewrite=True,
                        max_llm_calls=0,
                    )
                )
            source = "\n".join(path.read_text() for path in (root / "out").rglob("*.c"))
            self.assertIn("str.length", source)
            self.assertIn("stack0x8 = stack0x8;", source)
            self.assertNotIn("__frame_base", source)

    def test_annotations_preserve_parameters_and_constants(self):
        code = 'void f(int value @ rdi, int other @ 0x0) __noreturn { const char *s = "nullptr __pure @ rax"; for (;;) {} }'
        result = normalize_annotations(code)
        self.assertIn('"nullptr __pure @ rax"', result)
        self.assertEqual(
            ProjectWriter._extract_prototype(result, "f"),
            "void f(int value , int other )",
        )
        self.compile(result)
        self.compile(
            "#include <stddef.h>\n"
            + normalize_annotations("void *g(void) __pure { return nullptr; }")
        )

    def test_unknown_native_operations_are_blocking_diagnostics(self):
        self.assertIsNotNone(
            _PARSE_ERROR_PATTERNS.search("unexpected character <U+2753>")
        )
        self.assertIsNotNone(
            _PARSE_ERROR_PATTERNS.search(
                "expected function body after function declarator"
            )
        )
        self.assertIsNone(
            _PARSE_ERROR_PATTERNS.search(
                "too few arguments to function call, expected 4, have 2"
            )
        )

    def test_aggregate_value_keeps_designators_and_constants(self):
        code = 'struct Time { int sec, usec; }; void f(void) { struct Time t = struct Time { .sec = 0xa, .usec = 0 }; const char *s = "= struct Time {"; }'
        result = normalize_annotations(code)
        self.assertIn("= (struct Time){ .sec = 0xa, .usec = 0 }", result)
        self.assertIn('"= struct Time {"', result)
        self.compile(result)

    def test_native_local_tokens_resolve_collisions_without_lexical_edits(self):
        code = 'int f(void) { int cond_2 = 1; int cond:2 = cond_2; const char *s = "cond:2"; return cond:2; }'
        positions = [code.index("cond:2"), code.rindex("cond:2")]
        evidence = {
            "source_sha256": hashlib.sha256(code.encode()).hexdigest(),
            "tokens": [
                {"type": "LocalVariableToken", "text": "cond_2", "value": 1},
                *[
                    {
                        "type": "LocalVariableToken",
                        "text": "cond:2",
                        "value": 2,
                        "start": start,
                        "end": start + 6,
                    }
                    for start in positions
                ],
            ],
        }
        bound = local_token_bindings(evidence)
        self.assertEqual(bound["source_locals"][0]["alias"], "cond_2_1")
        result = apply_native_source_tokens(code, bound)
        self.assertIn('"cond:2"', result)
        self.assertIn("return cond_2_1;", result)
        self.compile(result)
        with self.assertRaisesRegex(ValueError, "cached source"):
            apply_native_source_tokens(code + " ", bound)

    def test_native_string_quotes_are_escaped_without_changing_existing_escapes(self):
        content = r'say "hello" and \"already escaped\"\n'
        code = 'const char *f(void) { return "' + content + '"; }'
        start = code.index(content)
        evidence = {
            "source_sha256": hashlib.sha256(code.encode()).hexdigest(),
            "tokens": [
                {
                    "type": "StringToken",
                    "text": content,
                    "start": start,
                    "end": start + len(content),
                }
            ],
        }
        result = apply_native_source_tokens(code, string_token_bindings(code, evidence))
        self.assertIn(r"say \"hello\" and \"already escaped\"\n", result)
        self.compile(result)

    def test_signed_literal_requires_matching_native_ils_and_widths(self):
        middle = SimpleNamespace(
            operation=SimpleNamespace(name="MLIL_CMP_SLT"),
            left=SimpleNamespace(size=4),
            right=SimpleNamespace(
                size=4, constant=-7, operation=SimpleNamespace(name="MLIL_CONST")
            ),
        )
        instruction = SimpleNamespace(
            operation=SimpleNamespace(name="HLIL_CMP_SLT"),
            address=0x1000,
            left=SimpleNamespace(
                operation=SimpleNamespace(name="HLIL_VAR"),
                expr_type=SimpleNamespace(
                    type_class=SimpleNamespace(name="IntegerTypeClass"),
                    signed=True,
                    width=4,
                ),
                var=SimpleNamespace(name="arg1"),
            ),
            right=SimpleNamespace(
                operation=SimpleNamespace(name="HLIL_CONST"),
                expr_index=8,
                size=4,
                constant=0xFFFFFFF9,
            ),
            mlil=middle,
        )
        record = signed_comparison_constant(instruction)
        self.assertEqual(record["bits"], 32)
        self.assertEqual(record["literal_expr_index"], 8)
        code = "int f(int32_t arg1) { return arg1 < 0xfffffff9; }"
        start = code.index("0xfffffff9")
        packet = {
            "source_sha256": hashlib.sha256(code.encode()).hexdigest(),
            "source_signed_constants": [
                {**record, "source": "0xfffffff9", "spans": [[start, start + 10]]}
            ],
        }
        result = apply_native_source_tokens(code, packet)
        self.assertIn("arg1 < ((int32_t)0xfffffff9)", result)
        self.compile("#include <stdint.h>\n" + result)
        middle.operation.name = "MLIL_CMP_ULT"
        self.assertIsNone(signed_comparison_constant(instruction))
        middle.operation.name = "MLIL_CMP_SLT"
        middle.left.size = 8
        self.assertIsNone(signed_comparison_constant(instruction))

    def test_native_member_gaps_and_nested_unions_keep_offsets(self):
        def integer(width):
            return SimpleNamespace(
                width=width,
                type_class=SimpleNamespace(name="IntegerTypeClass"),
                get_string_before_name=lambda: f"uint{width * 8}_t",
                get_string_after_name=lambda: "",
            )

        def member(name, offset, datatype):
            return SimpleNamespace(name=name, offset=offset, type=datatype, bit_width=0)

        nested = SimpleNamespace(
            width=4,
            alignment=1,
            base_structures=[],
            pointer_offset=0,
            type=SimpleNamespace(name="UnionStructureType"),
            type_class=SimpleNamespace(name="StructureTypeClass"),
            members=[member("word", 0, integer(4)), member("byte", 0, integer(1))],
        )
        record = SimpleNamespace(
            width=16,
            alignment=1,
            base_structures=[],
            pointer_offset=0,
            type=SimpleNamespace(name="StructStructureType"),
            members=[member("tag", 0, integer(1)), member("value", 8, nested)],
        )
        rendered = structure_declaration(record, "Record")
        self.assertIsNotNone(rendered)
        self.compile(
            "#include <stdint.h>\n#include <stddef.h>\n"
            + rendered
            + '\n_Static_assert(sizeof(struct Record) == 16, "extent");\n_Static_assert(_Alignof(struct Record) == 1, "alignment");\n_Static_assert(offsetof(struct Record, value) == 8, "field");'
        )
        record.members.append(member("overlap", 9, integer(4)))
        self.assertIsNone(structure_declaration(record, "Record"))


@unittest.skipUnless(
    os.getenv("CLAWMARK_TEST_BINARYNINJA") == "1", "opt-in Binary Ninja GUI integration"
)
class NativeBinaryNinjaTests(unittest.TestCase):
    def test_static_fixture_extraction_and_database_reuse(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, binary = root / "fixture.c", root / "fixture"
            source.write_text(
                "__attribute__((noinline)) int twice(int value) { return value * 2; }\nint main(void) { return twice(3); }\n"
                + r'const char *quoted(void) { return "a \"quoted\" message"; }'
                + "\n"
                + "__attribute__((noinline)) unsigned peek(void *p) { return *((unsigned *)p + 2); }\n"
            )
            subprocess.run(
                ["gcc", "-O0", str(source), "-o", str(binary)], check=True, timeout=30
            )
            for expected_cache in (False, True):
                backend = BinaryNinjaBackend(cache_dir=str(root / "cache"))
                try:
                    self.assertTrue(backend.open_binary(str(binary)))
                    self.assertEqual(
                        backend.native_metrics["native_cache_hit"], expected_cache
                    )
                    function = next(
                        item
                        for item in backend.get_functions_list()
                        if item["original_name"] == "twice"
                    )
                    code = backend.decompile_function(function["address"])
                    evidence = backend.get_function_evidence(function["address"])
                    self.assertIn("twice", code)
                    self.assertEqual(
                        evidence["source_sha256"],
                        hashlib.sha256(code.encode()).hexdigest(),
                    )
                    self.assertEqual(evidence["origin"], "binaryninja")
                    quoted = next(
                        item
                        for item in backend.get_functions_list()
                        if item["original_name"] == "quoted"
                    )
                    raw = backend.decompile_function(quoted["address"])
                    packet = backend.get_function_evidence(quoted["address"])
                    escaped = apply_native_source_tokens(
                        raw, string_token_bindings(raw, packet)
                    )
                    self.assertIn(r"a \"quoted\" message", escaped)
                    peek = next(
                        item
                        for item in backend.get_functions_list()
                        if item["original_name"] == "peek"
                    )
                    code = backend.decompile_function(peek["address"])
                    self.assertRegex(code, r"\*\((?:u?int32_t)\s*\*\)")
                finally:
                    backend.close()


if __name__ == "__main__":
    unittest.main()
