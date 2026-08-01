"""Provenance record linking reconstructed source back to the binary.

A SAST scanner reports findings against files and line numbers — `src/main.c:42`.
For reconstructed code that location is meaningless on its own: there is no
`main.c` in the binary, and `handle_request` is a name an LLM invented for
`fcn.00401a2c`. Without a record of how one became the other, every finding has
to be traced back to an address by hand.

`MANIFEST.json` is that record. It is written alongside the source and travels
with it into the scanner, so a finding can always be resolved back to the
function and address it came from.
"""

import json
import os
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional

MANIFEST_FILENAME = "MANIFEST.json"


@dataclass(frozen=True)
class BinaryProvenance:
    """Identity of the binary the source was recovered from."""

    file_name: str
    file_path: str
    sha256: str
    architecture: str
    format: str
    entry_point: Optional[str]


@dataclass(frozen=True)
class ReconstructedFunction:
    """One function, as it exists in both the binary and the emitted source."""

    emitted_name: str
    original_name: str
    address: str
    size: int
    source_file: str
    renamed_by_ai: bool
    rewritten_by_ai: bool


@dataclass(frozen=True)
class SkippedFunction:
    """A function that was deliberately not reconstructed, and why.

    Recorded rather than silently dropped: a scanner cannot report a
    vulnerability in code it never received, so the gaps in coverage need to be
    as visible as the coverage itself.
    """

    name: str
    address: str
    size: int
    reason: str


@dataclass(frozen=True)
class ValidationSummary:
    """How parseable the emitted source turned out to be."""

    compiler: str
    files_checked: int
    parse_errors: int
    type_errors: int
    is_parseable: bool


@dataclass
class ReconstructionManifest:
    """Everything needed to interpret a scan result against this source tree."""

    binary: BinaryProvenance
    decompiler: str
    ai_model: Optional[str]
    ai_renaming_enabled: bool
    ai_rewrite_enabled: bool
    functions: List[ReconstructedFunction] = field(default_factory=list)
    skipped_functions: List[SkippedFunction] = field(default_factory=list)
    validation: Optional[ValidationSummary] = None

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2, sort_keys=False)

    def write(self, output_dir: str) -> str:
        """Write MANIFEST.json into the project directory and return its path."""
        path = os.path.join(output_dir, MANIFEST_FILENAME)
        with open(path, "w", encoding="utf-8") as f:
            f.write(self.to_json())
            f.write("\n")
        return path


def build_source_file_index(
    groups: Dict[str, List[str]], subdir: str
) -> Dict[str, str]:
    """Invert ``{filename: [function names]}`` into ``{function name: path}``."""
    index: Dict[str, str] = {}
    for filename, func_names in groups.items():
        path = f"{subdir}/{filename}" if subdir else filename
        for name in func_names:
            index[name] = path
    return index
