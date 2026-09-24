"""Revalidate the actual files before allowing them to leave the workspace."""

import json
from pathlib import Path

from clawmark.validation import compiler as validator
from clawmark.reconstruction.store import file_hash
from clawmark.zeropath import PackagingError, _validate_scannable_project


def validate_upload(
    project_dir: str, *, allow_partial: bool = False, require_naming: bool = False
):
    _validate_scannable_project(project_dir)
    root = Path(project_dir).resolve()
    try:
        manifest = json.loads((root / "MANIFEST.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        manifest = {}
    if not isinstance(manifest, dict):
        manifest = {}
    if require_naming:
        naming = manifest.get("naming", {})
        eligible = (
            naming.get("eligible_functions") if isinstance(naming, dict) else None
        )
        if (
            not isinstance(naming, dict)
            or naming.get("enabled") is not True
            or naming.get("skip_reason")
            or type(eligible) is not int
            or eligible < 0
            or naming.get("reviewed_functions") != eligible
            or naming.get("unprocessed_functions") != 0
        ):
            raise PackagingError(
                "Upload stopped: required function/variable naming is incomplete or "
                "unverified. Resume reconstruction with --rename and sufficient "
                "--max-llm-calls, then retry --require-naming."
            )
    try:
        report = validator.validate_project(str(root))
    except validator.CompilerNotFound:
        report = None
    reasons = []
    try:
        state = json.loads(
            (root / "RECONSTRUCTION_STATUS.json").read_text(encoding="utf-8")
        )
    except (OSError, ValueError):
        state = {}
    if not isinstance(state, dict) or state.get("complete") is not True:
        reasons.append("reconstruction status is incomplete or unknown")
    if report is None or not report.is_parseable:
        reasons.append("source validation is unavailable or has blocking errors")
    coverage = manifest.get("coverage")
    if not isinstance(coverage, dict) or coverage.get("complete") is not True:
        reasons.append("binary coverage is incomplete or unknown")
    expected = manifest.get("source_hashes")
    actual = {
        str(p.relative_to(root)): file_hash(str(p))
        for p in root.rglob("*")
        if p.is_file()
        and p.suffix in (".c", ".h")
        and ".git" not in p.relative_to(root).parts
    }
    if not isinstance(expected, dict) or expected != actual:
        reasons.append("source files differ from the provenance record")
    if manifest.get("schema_version", 0) >= 3:
        quality = manifest.get("quality", {})
        try:
            checked = json.loads(
                (root / "QUALITY_REPORT.json").read_text(encoding="utf-8")
            )
            current = (
                quality.get("report_sha256")
                == file_hash(str(root / "QUALITY_REPORT.json"))
                and quality.get("evidence_sha256")
                == file_hash(str(root / "EVIDENCE.json"))
                and quality.get("target_sha256") == file_hash(str(root / "TARGET.json"))
                and checked.get("source_hashes") == actual
                and checked.get("schema_version") == 1
            )
            if not current:
                reasons.append("quality evidence is stale or inconsistent")
            if any(
                item.get("status") == "mismatch"
                for row in checked["functions"]
                for item in row["checks"]
            ) or any(
                item.get("status") == "mismatch"
                for item in checked.get("layout_checks", [])
            ):
                reasons.append("confirmed behavioral mismatches are present")
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            reasons.append("quality report or evidence is missing or invalid")
    if reasons:
        message = "; ".join(reasons)
        if not allow_partial:
            raise PackagingError(
                f"Upload stopped: {message}. Use --allow-partial to explicitly accept these gaps."
            )
        print(f"Partial upload explicitly enabled: {message}")
