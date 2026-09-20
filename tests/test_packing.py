"""Packed-input detection uses bounded reads and corroborating static evidence."""

from pathlib import Path
import tempfile
import unittest

from clawmark.backends.packing import is_upx_packed_pe
from tests.support import upx_pe_header


class PackingTests(unittest.TestCase):
    def test_upx_requires_pe_headers_sections_and_marker(self):
        packed = upx_pe_header()
        cases = (
            (packed, True),
            (b"\x7fELF" + packed, False),
            (packed.replace(b"UPX0", b"CODE"), False),
            (packed.replace(b"UPX1", b"DATA"), False),
            (packed.replace(b"UPX!", b"none"), False),
            (b"UPX0 UPX1 UPX!", False),
        )
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "sample.bin"
            for content, expected in cases:
                with self.subTest(expected=expected, content=content[:8]):
                    source.write_bytes(content)
                    self.assertEqual(is_upx_packed_pe(str(source)), expected)

    def test_truncated_and_out_of_bounds_pe_headers_are_not_packing_evidence(self):
        packed = upx_pe_header()
        bad_offset = packed[:60] + b"\xff" * 4 + packed[64:]
        bad_count = packed[:134] + b"\xff" * 2 + packed[136:]
        bad_optional = packed[:148] + b"\xff" * 2 + packed[150:]
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "sample.bin"
            for content in (
                *(packed[:length] for length in (0, 63, 140, 200, 440)),
                bad_offset,
                bad_count,
                bad_optional,
            ):
                with self.subTest(size=len(content)):
                    source.write_bytes(content)
                    self.assertFalse(is_upx_packed_pe(str(source)))
