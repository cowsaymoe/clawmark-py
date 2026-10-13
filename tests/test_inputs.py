"""Input races and process-boundary contracts, without native tools or samples."""

from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from clawmark import inputs
from clawmark.backends.ghidra import GhidraBackend, PROJECT_IDENTITY_EXCLUSIONS
from clawmark.backends.ghidra_worker import GhidraSession, verify_request_inputs
from clawmark.backends.symbol_files import (
    SymbolOptions,
    prepared_symbols,
    resolve_symbols,
)
from clawmark.inputs import (
    INPUT_POLICY,
    InputCancelled,
    InputChangedError,
    InputCorruptError,
    input_snapshot,
)
from tests.support import codeview_pe, pdb7_file


class InputTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.root / "input.bin"
        self.source.write_bytes(b"original bytes")
        self.copies = self.root / "copies"
        self.copies.mkdir()

    def test_copy_survives_source_changes_and_cleanup_preserves_source(self):
        with input_snapshot(self.source, parent=self.copies) as snapshot:
            copy = snapshot.path
            self.assertNotEqual(copy, self.source)
            self.assertEqual(
                snapshot.sha256, hashlib.sha256(b"original bytes").hexdigest()
            )
            self.assertEqual(snapshot.original_path, self.source)
            self.assertEqual(snapshot.verification_record()["policy"], INPUT_POLICY)
            self.assertEqual(copy.stat().st_mode & 0o777, 0o400)
            self.source.write_bytes(b"changed after acquisition")
            snapshot.verify()
            self.assertEqual(copy.read_bytes(), b"original bytes")
        self.assertFalse(copy.exists())
        self.assertEqual(self.source.read_bytes(), b"changed after acquisition")

    @contextmanager
    def after_copy(self, action):
        read_digest = inputs._read_digest

        def read(stream, size, expires, cancelled, destination=None):
            result = read_digest(stream, size, expires, cancelled, destination)
            if destination is not None:
                action()
            return result

        with patch.object(inputs, "_read_digest", side_effect=read):
            yield

    def test_replacement_and_in_place_changes_during_copy_are_rejected(self):
        def replace():
            replacement = self.root / "replacement"
            replacement.write_bytes(b"original bytes")
            replacement.replace(self.source)

        def modify():
            previous = self.source.stat()
            self.source.write_bytes(b"modified bytes")
            os.utime(self.source, ns=(previous.st_atime_ns, previous.st_mtime_ns))

        for action in (
            replace,
            modify,
            lambda: self.source.write_bytes(b"short"),
            self.source.unlink,
        ):
            with self.subTest(action=action):
                self.source.write_bytes(b"original bytes")
                with self.after_copy(action), self.assertRaises(InputChangedError):
                    with input_snapshot(self.source, parent=self.copies):
                        self.fail("Changed bytes must not be committed")
                self.assertEqual(list(self.copies.iterdir()), [])

    def test_truncation_and_growth_mid_read_are_bounded(self):
        for changed in (b"", b"x" * (3 * inputs.CHUNK_BYTES)):
            self.source.write_bytes(b"x" * (2 * inputs.CHUNK_BYTES))
            checks = 0

            def cancel():
                nonlocal checks
                checks += 1
                if checks == 2:
                    self.source.write_bytes(changed)
                return False

            with self.assertRaises(InputChangedError):
                with input_snapshot(self.source, parent=self.copies, cancelled=cancel):
                    self.fail("Unstable source accepted")
            self.assertEqual(list(self.copies.iterdir()), [])

    def test_cancel_timeout_and_copy_failure_remove_only_owned_resources(self):
        sentinel = self.copies / "unrelated"
        sentinel.write_text("keep")
        with self.assertRaises(InputCancelled):
            with input_snapshot(
                self.source, parent=self.copies, cancelled=lambda: True
            ):
                self.fail("Cancellation ignored")
        with patch.object(inputs.time, "monotonic", side_effect=[0, 2]):
            with self.assertRaises(TimeoutError):
                with input_snapshot(self.source, parent=self.copies, timeout=1):
                    self.fail("Deadline ignored")
        with patch.object(inputs, "_read_digest", side_effect=OSError("disk full")):
            with self.assertRaisesRegex(OSError, "disk full"):
                with input_snapshot(self.source, parent=self.copies):
                    self.fail("Copy failure ignored")
        self.assertEqual(list(self.copies.iterdir()), [sentinel])
        self.assertEqual(self.source.read_bytes(), b"original bytes")

    def test_corrupt_or_missing_copy_is_not_verified(self):
        for data in (b"modified bytes", b"short", None):
            with input_snapshot(self.source, parent=self.copies) as snapshot:
                snapshot.path.chmod(0o600)
                if data is None:
                    snapshot.path.unlink()
                else:
                    snapshot.path.write_bytes(data)
                with self.assertRaises(InputCorruptError):
                    snapshot.verify()

    def test_cancellation_and_keyboard_interrupt_mid_copy_clean_up(self):
        for interrupted in (False, True):
            calls = 0

            def cancelled():
                nonlocal calls
                calls += 1
                if calls == 2 and interrupted:
                    raise KeyboardInterrupt()
                return calls == 2

            with patch.object(inputs, "CHUNK_BYTES", 4):
                with self.assertRaises(
                    KeyboardInterrupt if interrupted else InputCancelled
                ):
                    with input_snapshot(
                        self.source, parent=self.copies, cancelled=cancelled
                    ):
                        self.fail("Interrupted copy was accepted")
            self.assertEqual(list(self.copies.iterdir()), [])
            self.assertEqual(self.source.read_bytes(), b"original bytes")

    def test_non_regular_files_are_rejected_without_blocking(self):
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        for path in (self.root, fifo):
            with self.assertRaises((ValueError, IsADirectoryError)):
                with input_snapshot(path, parent=self.copies):
                    self.fail("Non-regular file accepted")

    def test_worker_rejects_corruption_before_starting_native_tools(self):
        with input_snapshot(self.source) as snapshot:
            request = {
                "source": str(snapshot.path),
                "symbol_file": None,
                "input_verification": {
                    "binary": snapshot.verification_record(),
                    "symbol_file": None,
                },
            }
            self.assertEqual(
                verify_request_inputs(request), request["input_verification"]
            )
            snapshot.path.chmod(0o600)
            snapshot.path.write_bytes(b"modified bytes")
            with self.assertRaises(InputCorruptError):
                GhidraSession().open(request)

    def test_prepared_backend_survives_worker_close_and_rejects_another_source(self):
        backend = GhidraBackend()
        with input_snapshot(self.source) as snapshot:
            with backend.prepare_input(snapshot):
                backend.close()
                self.source.write_bytes(b"changed original")
                backend.verify_inputs()
                self.assertTrue(snapshot.path.exists())
                with patch.object(
                    backend, "_open_snapshot", return_value=True
                ) as opened:
                    self.assertTrue(backend.open_binary(str(snapshot.path)))
                    self.assertEqual(opened.call_args.args[0], snapshot)
                with self.assertRaisesRegex(ValueError, "different binary"):
                    backend.open_binary(str(self.root / "other"))
        self.assertNotIn("input_policy", PROJECT_IDENTITY_EXCLUSIONS)

    def test_direct_backend_owns_copy_until_close_including_failed_open(self):
        backend = GhidraBackend()
        captured = []

        def open_copy(snapshot):
            captured.append(snapshot.path)
            self.assertNotEqual(snapshot.path, self.source)
            return True

        with patch.object(backend, "_open_snapshot", side_effect=open_copy):
            self.assertTrue(backend.open_binary(str(self.source)))
            self.assertTrue(captured[0].exists())
            backend.close()
            self.assertFalse(captured[0].exists())
        with patch.object(
            backend, "_open_snapshot", side_effect=RuntimeError("native failure")
        ):
            with self.assertRaisesRegex(RuntimeError, "native failure"):
                backend.open_binary(str(self.source))
        self.assertIsNone(backend._owned_inputs)
        self.assertIsNone(backend._prepared_input)


class SymbolInputTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.binary = self.root / "sample.exe"
        self.pdb = self.root / "sample.pdb"
        self.binary.write_bytes(codeview_pe())
        self.pdb.write_bytes(pdb7_file())
        self.cache = self.root / "cache"

    def test_adjacent_lookup_uses_original_path_and_committed_pe_bytes(self):
        with input_snapshot(self.binary) as binary:
            self.binary.write_bytes(codeview_pe(guid=b"x" * 16))
            with prepared_symbols(
                binary, cache_dir=self.cache, options=SymbolOptions("local")
            ) as resolution:
                applied = resolution.symbol_file
                self.assertEqual(resolution.source, str(self.binary))
                self.assertEqual(applied.origin, "adjacent")
                self.assertNotEqual(applied.path, self.pdb)
                self.pdb.write_bytes(pdb7_file(guid=b"y" * 16))
                applied.snapshot.verify()
                self.assertEqual(applied.path.read_bytes(), pdb7_file())
            self.assertFalse(applied.path.exists())

    def test_supplied_and_cached_symbols_are_snapshotted_before_guid_reads(self):
        for origin in ("supplied", "cache"):
            with self.subTest(origin=origin), input_snapshot(self.binary) as binary:
                if origin == "cache":
                    destination = (
                        self.cache
                        / "symbols"
                        / "030201000504070608090A0B0C0D0E0F1"
                        / "sample.pdb"
                    )
                    destination.parent.mkdir(parents=True)
                    destination.write_bytes(pdb7_file())
                    self.pdb.unlink()
                options = SymbolOptions(
                    "local", str(self.pdb) if origin == "supplied" else None
                )
                with prepared_symbols(
                    binary, cache_dir=self.cache, options=options
                ) as resolution:
                    applied = resolution.symbol_file
                    self.assertEqual(applied.origin, origin)
                    self.assertEqual(applied.sha256, applied.snapshot.sha256)
                    applied.snapshot.verify()

    def test_earlier_symbol_resolution_cannot_import_changed_pdb_bytes(self):
        supplied = resolve_symbols(str(self.binary), cache_dir=self.cache, mode="local")
        self.pdb.write_bytes(pdb7_file(age=2))
        with input_snapshot(self.binary) as binary:
            with self.assertRaisesRegex(InputChangedError, "Symbol file changed"):
                with prepared_symbols(
                    binary,
                    cache_dir=self.cache,
                    options=SymbolOptions(),
                    supplied=supplied,
                ):
                    self.fail("Stale symbol digest accepted")

    def test_worker_checks_symbol_copy_as_well_as_binary(self):
        with input_snapshot(self.binary) as binary:
            with prepared_symbols(
                binary, cache_dir=self.cache, options=SymbolOptions("local")
            ) as resolution:
                applied = resolution.symbol_file
                request = {
                    "source": str(binary.path),
                    "symbol_file": str(applied.path),
                    "input_verification": {
                        "binary": binary.verification_record(),
                        "symbol_file": applied.snapshot.verification_record(),
                    },
                }
                verify_request_inputs(request)
                applied.path.chmod(0o600)
                applied.path.write_bytes(pdb7_file(age=2))
                with self.assertRaises(InputCorruptError):
                    verify_request_inputs(request)
