"""Symbol files are identified, verified, and applied under an explicit policy."""

import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import Mock, patch

from clawmark.backends.symbol_files import (
    DEFAULT_SYMBOL_SERVER,
    CodeViewIdentity,
    format_guid,
    identity_fields,
    pdb_codeview_identity,
    pe_codeview_identity,
    resolve_symbols,
    safe_symbol_name,
    symbol_provenance,
    symbol_server_url,
    symbol_source_histogram,
)
from tests.support import codeview_pe, pdb7_file

# The identity of the Windows 11 winlogon.exe this feature was developed
# against, and the symbol-server path that was confirmed to serve its PDB.
WINLOGON_GUID = "25D2E1BED4DFA958C747FFC83693A1EA"
WINLOGON_URL = (
    "https://msdl.microsoft.com/download/symbols/"
    "winlogon.pdb/25D2E1BED4DFA958C747FFC83693A1EA1/winlogon.pdb"
)


class CodeViewTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.binary = self.root / "sample.exe"

    def test_codeview_record_is_read_from_pe32_and_pe32_plus(self):
        for magic in (0x10B, 0x20B):
            with self.subTest(magic=hex(magic)):
                self.binary.write_bytes(codeview_pe(age=7, magic=magic))
                identity = pe_codeview_identity(str(self.binary))
                self.assertIsNotNone(identity)
                self.assertEqual(identity.name, "sample.pdb")
                self.assertEqual(identity.age, 7)
                self.assertEqual(identity.guid, format_guid(bytes(range(16))))

    def test_inputs_without_a_usable_record_report_none_rather_than_failing(self):
        image = codeview_pe()
        cases = {
            "not a PE": b"\x7fELF" + bytes(2048),
            "empty": b"",
            "truncated header": image[:63],
            "bad e_lfanew": image[:60] + b"\xff" * 4 + image[64:],
            "unknown optional magic": image[:152] + b"\x07\x02" + image[154:],
            "nb10 record": codeview_pe(signature=b"NB10"),
            "no debug directory": codeview_pe(directory_entries=0)[:0x400]
            + bytes(0x400),
            "non pdb name": codeview_pe(name=b"sample.exe"),
        }
        for label, content in cases.items():
            with self.subTest(case=label):
                self.binary.write_bytes(content)
                self.assertIsNone(pe_codeview_identity(str(self.binary)))

    def test_too_few_data_directories_is_not_a_debug_reference(self):
        image = bytearray(codeview_pe())
        # NumberOfRvaAndSizes below the debug entry index.
        image[152 + 108 : 152 + 112] = (3).to_bytes(4, "little")
        self.binary.write_bytes(bytes(image))
        self.assertIsNone(pe_codeview_identity(str(self.binary)))

    def test_disagreeing_codeview_records_are_refused_not_guessed(self):
        self.binary.write_bytes(codeview_pe(directory_entries=2))
        with self.assertRaisesRegex(ValueError, "disagreeing CodeView"):
            pe_codeview_identity(str(self.binary))


class SymbolNameTests(unittest.TestCase):
    def test_embedded_names_cannot_escape_one_path_segment(self):
        for embedded, expected in (
            (r"..\..\etc\passwd.pdb", "passwd.pdb"),
            (r"C:\build\obj\winlogon.pdb", "winlogon.pdb"),
            ("a/b.pdb", "b.pdb"),
        ):
            with self.subTest(embedded=embedded):
                self.assertEqual(safe_symbol_name(embedded), expected)

    def test_unusable_names_are_rejected(self):
        for embedded in (
            "",
            ".",
            "..",
            "x" * 200 + ".pdb",
            "sample.exe",
            "samp\x00le.pdb",
            "sam ple.pdb",
        ):
            with self.subTest(embedded=embedded):
                with self.assertRaises(ValueError):
                    safe_symbol_name(embedded)

    def test_server_url_matches_the_confirmed_symbol_server_path(self):
        identity = CodeViewIdentity(name="winlogon.pdb", guid=WINLOGON_GUID, age=1)
        self.assertEqual(
            symbol_server_url(DEFAULT_SYMBOL_SERVER, identity), WINLOGON_URL
        )

    def test_age_is_rendered_in_hexadecimal_without_padding(self):
        for age, suffix in ((0, "0"), (1, "1"), (10, "A"), (255, "FF")):
            with self.subTest(age=age):
                identity = CodeViewIdentity(name="a.pdb", guid=WINLOGON_GUID, age=age)
                self.assertTrue(
                    symbol_server_url(DEFAULT_SYMBOL_SERVER, identity).endswith(
                        f"/a.pdb/{WINLOGON_GUID}{suffix}/a.pdb"
                    )
                )

    def test_plaintext_symbol_servers_are_refused(self):
        identity = CodeViewIdentity(name="a.pdb", guid=WINLOGON_GUID, age=1)
        with self.assertRaisesRegex(ValueError, "https"):
            symbol_server_url("http://symbols.example", identity)


class PdbHeaderTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "sample.pdb"

    def test_pdb_reports_its_own_guid_and_age(self):
        self.path.write_bytes(pdb7_file(age=9))
        identity = pdb_codeview_identity(self.path)
        self.assertIsNotNone(identity)
        self.assertEqual(identity.age, 9)
        self.assertEqual(identity.guid, format_guid(bytes(range(16))))

    def test_malformed_containers_report_none_and_terminate(self):
        image = pdb7_file()
        cases = {
            "empty": b"",
            "wrong magic": b"NOTMSF" + image[6:],
            "truncated": image[:40],
            "block size zero": image[:32] + bytes(4) + image[36:],
            "block size not a power of two": image[:32]
            + (700).to_bytes(4, "little")
            + image[36:],
            "directory past end": image[:44]
            + (1 << 30).to_bytes(4, "little")
            + image[48:],
            "block map past end": image[:52]
            + (9999).to_bytes(4, "little")
            + image[56:],
            "no directory bytes": image[:44] + bytes(4) + image[48:],
        }
        for label, content in cases.items():
            with self.subTest(case=label):
                self.path.write_bytes(content)
                self.assertIsNone(pdb_codeview_identity(self.path))


class ResolutionTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.cache = self.root / "cache"
        self.binary = self.root / "sample.exe"
        self.binary.write_bytes(codeview_pe())
        self.identity = pe_codeview_identity(str(self.binary))

    def cached_files(self):
        """No partial download and no pending temporary may survive a failure."""
        return [item for item in (self.cache / "symbols").rglob("*") if item.is_file()]

    def place(self, path: Path, guid=bytes(range(16)), age=1):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(pdb7_file(guid=guid, age=age))
        return path

    def test_symbol_less_runs_keep_their_previous_cache_identity(self):
        # An absent key, not a null one: existing native projects and cached
        # decompilations from before this feature must stay reusable.
        for mode in ("off", "local"):
            with self.subTest(mode=mode):
                resolution = resolve_symbols(
                    str(self.binary), cache_dir=self.cache, mode=mode
                )
                self.assertEqual(identity_fields(resolution), {})

    def test_an_applied_file_contributes_its_content_hash_to_identity(self):
        self.place(self.cache / "symbols" / self.identity.cache_key() / "sample.pdb")
        resolution = resolve_symbols(
            str(self.binary), cache_dir=self.cache, mode="local"
        )
        self.assertEqual(resolution.status, "applied")
        fields = identity_fields(resolution)["symbol_file"]
        self.assertEqual(fields["guid"], self.identity.guid)
        self.assertEqual(fields["apply"], "force-load-v1")
        self.assertEqual(len(fields["sha256"]), 64)

    def test_a_pdb_beside_the_binary_is_used_without_the_network(self):
        self.place(self.binary.parent / "sample.pdb")
        resolution = resolve_symbols(
            str(self.binary), cache_dir=self.cache, mode="local"
        )
        self.assertEqual(resolution.symbol_file.origin, "adjacent")

    def test_an_age_difference_does_not_reject_the_matching_file(self):
        # Microsoft's public PDBs report a different age than the PE's CodeView
        # record while carrying the same GUID; requiring both would reject the
        # correct file for winlogon.exe, so the GUID alone gates acceptance.
        self.place(self.binary.parent / "sample.pdb", age=41)
        resolution = resolve_symbols(
            str(self.binary), cache_dir=self.cache, mode="local"
        )
        self.assertEqual(resolution.status, "applied")
        self.assertEqual(resolution.symbol_file.identity.age, 1)
        self.assertEqual(resolution.symbol_file.file_age, 41)
        self.assertEqual(symbol_provenance(resolution)["applied"]["file_age"], 41)

    def test_a_file_from_another_build_is_refused_in_every_mode(self):
        self.place(self.binary.parent / "sample.pdb", guid=bytes(range(16, 32)))
        for mode in ("local", "download"):
            with self.subTest(mode=mode):
                with self.assertRaisesRegex(RuntimeError, "does not belong"):
                    resolve_symbols(str(self.binary), cache_dir=self.cache, mode=mode)

    def test_local_and_off_modes_never_open_a_socket(self):
        opener = Mock(side_effect=AssertionError("symbol download attempted"))
        with patch("urllib.request.build_opener", opener):
            for mode in ("off", "local"):
                with self.subTest(mode=mode):
                    resolve_symbols(str(self.binary), cache_dir=self.cache, mode=mode)
        opener.assert_not_called()

    def test_a_missing_local_file_names_the_download_option(self):
        resolution = resolve_symbols(
            str(self.binary), cache_dir=self.cache, mode="local"
        )
        self.assertEqual(resolution.status, "not_found")
        self.assertIn("--symbols download", resolution.detail)

    def test_non_pe_inputs_are_an_ordinary_outcome(self):
        elf = self.root / "sample.elf"
        elf.write_bytes(b"\x7fELF" + bytes(2048))
        resolution = resolve_symbols(str(elf), cache_dir=self.cache, mode="download")
        self.assertEqual(resolution.status, "unsupported_format")
        self.assertIsNone(resolution.requested)

    def test_a_missing_explicit_symbol_file_is_fatal(self):
        with self.assertRaisesRegex(RuntimeError, "Symbol file not found"):
            resolve_symbols(
                str(self.binary),
                cache_dir=self.cache,
                mode="local",
                symbol_file=str(self.root / "absent.pdb"),
            )

    def test_a_failed_download_is_fatal_and_hides_the_url(self):
        opener = Mock()
        opener.open.side_effect = urllib.error.URLError("unreachable")
        with patch("urllib.request.build_opener", return_value=opener):
            with self.assertRaises(RuntimeError) as caught:
                resolve_symbols(str(self.binary), cache_dir=self.cache, mode="download")
        message = str(caught.exception)
        self.assertIn("--symbols local", message)
        self.assertNotIn("msdl.microsoft.com", message)
        self.assertFalse(self.cached_files())

    def test_a_rejected_request_reports_the_status_without_the_url(self):
        opener = Mock()
        opener.open.side_effect = urllib.error.HTTPError(
            "https://symbols.invalid/x", 404, "Not Found", {}, None
        )
        with patch("urllib.request.build_opener", return_value=opener):
            with self.assertRaisesRegex(RuntimeError, "HTTP 404"):
                resolve_symbols(str(self.binary), cache_dir=self.cache, mode="download")
        self.assertFalse(self.cached_files())

    def test_an_oversized_download_is_aborted_and_leaves_nothing_behind(self):
        from clawmark.backends.symbol_files import MAX_SYMBOL_FILE_BYTES

        chunk = b"\0" * (1024 * 1024)
        stream = Mock()
        stream.read.return_value = chunk
        stream.__enter__ = Mock(return_value=stream)
        stream.__exit__ = Mock(return_value=False)
        opener = Mock()
        opener.open.return_value = stream
        with patch("urllib.request.build_opener", return_value=opener):
            with patch(
                "clawmark.backends.symbol_files.MAX_SYMBOL_FILE_BYTES",
                min(MAX_SYMBOL_FILE_BYTES, 4 * len(chunk)),
            ):
                with self.assertRaisesRegex(ValueError, "size limit"):
                    resolve_symbols(
                        str(self.binary), cache_dir=self.cache, mode="download"
                    )
        self.assertFalse(self.cached_files())

    def test_an_unknown_mode_is_refused(self):
        with self.assertRaisesRegex(ValueError, "Symbol mode"):
            resolve_symbols(str(self.binary), cache_dir=self.cache, mode="maybe")


class ProvenanceTests(unittest.TestCase):
    def test_every_status_reports_a_complete_record(self):
        expected = {
            "schema_version",
            "mode",
            "status",
            "detail",
            "requested",
            "applied",
        }
        self.assertEqual(set(symbol_provenance(None)), expected)
        self.assertEqual(symbol_provenance(None)["status"], "unsupported_backend")

    def test_recovered_name_provenance_is_counted(self):
        functions = [
            {"provenance": {"symbol_source": "IMPORTED"}},
            {"provenance": {"symbol_source": "IMPORTED"}},
            {"provenance": {"symbol_source": "DEFAULT"}},
            {"provenance": {}},
            {},
        ]
        self.assertEqual(
            symbol_source_histogram(functions), {"DEFAULT": 1, "IMPORTED": 2}
        )
