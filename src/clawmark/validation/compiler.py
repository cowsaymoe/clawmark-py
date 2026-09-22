"""Syntax validation for reconstructed C projects.

Reconstructed code is never going to be clean C — it comes out of a decompiler,
not a compiler — so the point of this module is not to prove correctness. It is
to answer one question the rest of the pipeline depends on: *can a SAST scanner
parse this?*

Diagnostics distinguish blocking syntax/declaration failures from other type
diagnostics. This is a local eligibility check, not evidence of ZeroPath's
actual parse coverage, call graph, or vulnerability recall. Type uncertainty
can still affect a scanner even when the local gate passes.

Validation is compile-only (``-fsyntax-only``). Nothing is linked, and nothing
is ever executed.
"""

import logging
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from typing import List, Optional, Tuple
from dataclasses import asdict
from pathlib import Path

from clawmark.reconstruction.store import file_hash, fingerprint
from clawmark.validation.target import (
    compiler_flags,
    find_clang,
    project_info,
    target_triple,
)
from clawmark.validation.source_evidence import compiler_identity

logger = logging.getLogger(__name__)

# Compilers tried in order. Both accept -fsyntax-only and the same diagnostic
# format, so either works.
_CANDIDATE_COMPILERS = ("gcc", "clang", "cc")

# Decompiled code routinely trips these, and they are recoverable: the parser
# still produces a usable tree.
# "expected" alone is too broad: an argument-count mismatch reads "too few
# arguments to function 'f'; expected 4, have 2", which is a type error, not a
# parse failure. Matching it inflated the parse count and would make --strict
# refuse an upload over something a scanner handles fine. Only a syntactic
# "expected <token>" counts.
_PARSE_ERROR_PATTERNS = re.compile(
    r"expected ['‘]"
    r"|expected (?:expression|identifier|declaration|statement|specifier)"
    r"|expected function body"
    r"|stray |unexpected character|unterminated |invalid preprocessing"
    r"|unknown type name|missing binary operator"
    r"|declaration specifiers|invalid suffix .*constant|^#error\b"
    r"|conflicting types for|conflicting type qualifiers|static assertion failed",
)

# "-std=gnu17" matters: under C23 rules an empty parameter list "()" means
# "(void)", which turns every unprototyped extern we emit for an unknown import
# into a spurious argument-count error.
_COMPILER_FLAGS = ("-std=gnu17", "-fsyntax-only", "-w")
_COMPILER_TIMEOUT_SECONDS = 60

_DIAGNOSTIC_RE = re.compile(
    r"^(?P<file>.+?):(?P<line>\d+)(?::\d+)?:\s*"
    r"(?P<kind>fatal error|error):\s*(?P<message>.*)$"
)


class CompilerNotFound(RuntimeError):
    """No C compiler is available, so parseability cannot be checked at all."""


@dataclass(frozen=True)
class Diagnostic:
    """A single compiler error against a reconstructed source file."""

    file: str
    line: int
    message: str
    blocks_parsing: bool


@dataclass(frozen=True)
class ValidationReport:
    """The outcome of syntax-checking every source file in a project."""

    compiler: str
    files_checked: int
    diagnostics: Tuple[Diagnostic, ...]
    target: Optional[str] = None
    target_verified: bool = False
    cached_files: int = 0

    @property
    def parse_errors(self) -> List[Diagnostic]:
        """Syntax/declaration diagnostics that block the local eligibility gate."""
        return [d for d in self.diagnostics if d.blocks_parsing]

    @property
    def type_errors(self) -> List[Diagnostic]:
        """Other type diagnostics, retained as unresolved interpretation risks."""
        return [d for d in self.diagnostics if not d.blocks_parsing]

    @property
    def is_parseable(self) -> bool:
        """True when no blocking diagnostic was reported by the local compiler."""
        return not self.parse_errors

    @property
    def files_with_parse_errors(self) -> List[str]:
        return sorted({d.file for d in self.parse_errors})


def find_c_compiler() -> Optional[str]:
    """Return the first available C compiler, or None if there is none."""
    for candidate in _CANDIDATE_COMPILERS:
        path = shutil.which(candidate)
        if path:
            return path
    return None


def _collect_sources(project_dir: str) -> Tuple[List[str], str]:
    """Find the project's .c files and the include directory they expect.

    Handles both layouts ProjectWriter emits: ``src/`` + ``include/`` for a
    multi-file project, and bare ``.c`` files at the root for ``--single-file``.
    """
    src_dir = os.path.join(project_dir, "src")
    include_dir = os.path.join(project_dir, "include")

    if os.path.isdir(src_dir):
        search_dir = src_dir
    else:
        search_dir = project_dir

    sources = sorted(
        os.path.join(search_dir, name)
        for name in os.listdir(search_dir)
        if name.endswith(".c")
    )
    return sources, include_dir if os.path.isdir(include_dir) else project_dir


def _diagnostic_path(path: str, project_dir: str) -> str:
    """Return a stable project-relative path for compiler diagnostics."""
    path = path.strip().strip('"')
    if path.startswith("<") and path.endswith(">"):
        return path

    try:
        absolute_path = path if os.path.isabs(path) else os.path.join(project_dir, path)
        relative_path = os.path.relpath(absolute_path, project_dir)
    except (OSError, ValueError):
        # On Windows, relpath raises for paths on a different drive. Preserve
        # the compiler's path rather than losing the diagnostic altogether.
        relative_path = path
    return relative_path.replace("\\", "/").replace(os.sep, "/")


def _blocking_diagnostic(file: str, project_dir: str, message: str) -> Diagnostic:
    """Build a parse-blocking diagnostic for failures without source locations."""
    return Diagnostic(
        file=_diagnostic_path(file, project_dir),
        line=0,
        message=message,
        blocks_parsing=True,
    )


def validate_project(
    project_dir: str, *, store=None, headers_only: bool = False
) -> ValidationReport:
    """Syntax-check shared headers, optionally continuing through source files.

    Header preflight shares the ordinary per-file cache, but never counts
    function bodies as checked or promotes a project to complete coverage.

    Raises:
        CompilerNotFound: when no C compiler is installed. Callers that treat
            parseability as a gate should surface this rather than silently
            reporting a clean project it never actually checked.
    """
    project_dir = os.path.abspath(project_dir)
    info = project_info(project_dir)
    clang = find_clang() if info.get("abi") else None
    compiler = clang or find_c_compiler()
    if compiler is None:
        raise CompilerNotFound(
            "No C compiler found (tried: "
            + ", ".join(_CANDIDATE_COMPILERS)
            + "). Install one to validate reconstructed output."
        )

    sources, include_dir = _collect_sources(project_dir)
    diagnostics: List[Diagnostic] = []

    if not sources and not headers_only:
        diagnostics.append(
            _blocking_diagnostic(
                "<project>", project_dir, "no C source files found to validate"
            )
        )

    headers = sorted(
        os.path.join(include_dir, name)
        for name in os.listdir(include_dir)
        if name.endswith(".h")
    )
    files_checked = 0
    cached_files = 0
    flags = compiler_flags(info, clang=bool(clang))
    header_hashes = {
        str(Path(path).relative_to(project_dir)): file_hash(path) for path in headers
    }
    identity = compiler_identity(compiler) if store else None
    for source in [*headers, *([] if headers_only else sources)]:
        key = fingerprint(
            [
                4,
                str(Path(source).relative_to(project_dir)),
                file_hash(source),
                header_hashes,
                identity,
                flags,
            ]
        )
        cached = store.get("compiler", key) if store else None
        if cached is not None:
            diagnostics.extend(Diagnostic(**item) for item in cached)
            cached_files += 1
            files_checked += int(source in sources)
            if source in headers and any(d.blocks_parsing for d in diagnostics):
                break
            continue
        previous_count = len(diagnostics)
        try:
            result = subprocess.run(
                [compiler, *flags, "-x", "c", f"-I{include_dir}", source],
                capture_output=True,
                text=True,
                cwd=project_dir,
                timeout=_COMPILER_TIMEOUT_SECONDS,
            )
        except subprocess.TimeoutExpired:
            diagnostics.append(
                _blocking_diagnostic(
                    source,
                    project_dir,
                    f"compiler timed out after {_COMPILER_TIMEOUT_SECONDS}s",
                )
            )
            continue
        except OSError as exc:
            diagnostics.append(
                _blocking_diagnostic(
                    source, project_dir, f"compiler could not be run: {exc}"
                )
            )
            continue

        if source in sources:
            files_checked += 1
        parsed = _parse_diagnostics(result.stderr or "", project_dir)
        diagnostics.extend(parsed)
        unparsed_errors = [
            line.strip()
            for line in (result.stderr or "").splitlines()
            if re.search(r"\b(?:fatal\s+)?error\s*:", line, re.IGNORECASE)
            and _DIAGNOSTIC_RE.match(line.strip()) is None
            and re.match(r"^\s*(?:\d+\s*)?\|", line) is None
        ]
        if unparsed_errors:
            diagnostics.append(
                _blocking_diagnostic(
                    source,
                    project_dir,
                    "compiler emitted an unparsed error diagnostic: "
                    + unparsed_errors[0],
                )
            )
        elif result.returncode != 0 and not parsed:
            diagnostics.append(
                _blocking_diagnostic(
                    source,
                    project_dir,
                    f"compiler exited with status {result.returncode} "
                    "without a parseable diagnostic",
                )
            )

        if store:
            store.put(
                "compiler", key, [asdict(item) for item in diagnostics[previous_count:]]
            )
        if source in headers and any(d.blocks_parsing for d in diagnostics):
            break

    return ValidationReport(
        compiler=os.path.basename(compiler),
        files_checked=files_checked,
        diagnostics=tuple(diagnostics),
        target=target_triple(info),
        target_verified=bool(clang and target_triple(info)),
        cached_files=cached_files,
    )


def _parse_diagnostics(stderr: str, project_dir: str) -> List[Diagnostic]:
    """Turn raw compiler stderr into structured diagnostics."""
    found: List[Diagnostic] = []
    for line in stderr.splitlines():
        match = _DIAGNOSTIC_RE.match(line.strip())
        if not match:
            continue
        path = _diagnostic_path(match.group("file"), project_dir)
        message = match.group("message")
        found.append(
            Diagnostic(
                file=path,
                line=int(match.group("line")),
                message=message,
                blocks_parsing=match.group("kind") == "fatal error"
                or bool(_PARSE_ERROR_PATTERNS.search(message)),
            )
        )
    return found


def _summarize(diagnostics: List[Diagnostic], limit: int) -> List[Tuple[str, int]]:
    """Group diagnostics by message, most frequent first."""
    counts: dict = {}
    for d in diagnostics:
        counts[d.message] = counts.get(d.message, 0) + 1
    return sorted(counts.items(), key=lambda kv: kv[1], reverse=True)[:limit]


def render_report(report: ValidationReport, binary_name: str) -> str:
    """Render a Markdown summary of a validation run."""
    lines = [
        "# Reconstruction report",
        "",
        f"Source reconstructed from `{binary_name}` by ClawMark.",
        "",
        "## Parseability",
        "",
        (
            "Every source file passed the local syntax/declaration gate. "
            "Scanner coverage and semantic fidelity still require separate evaluation."
            if report.is_parseable
            else "**Some files failed the syntax/declaration gate.** "
            "Their scanner coverage is unresolved."
        ),
        "",
        f"- Compiler: `{report.compiler}` (`-fsyntax-only`; nothing is linked or run)",
        f"- Files checked: {report.files_checked}",
        f"- Parse-blocking errors: {len(report.parse_errors)}",
        f"- Other type diagnostics: {len(report.type_errors)}",
        "",
    ]

    if report.parse_errors:
        lines.extend(["## Files that failed to parse", ""])
        for path in report.files_with_parse_errors:
            hits = [d for d in report.parse_errors if d.file == path]
            lines.append(
                f"- `{path}` — {len(hits)} error(s), first at line {hits[0].line}"
            )
        lines.append("")
        lines.extend(["### Most common parse errors", ""])
        for message, count in _summarize(report.parse_errors, 10):
            lines.append(f"- {count}x {message}")
        lines.append("")

    if report.type_errors:
        lines.extend(
            [
                "## Type errors",
                "",
                "These diagnostics are retained as type uncertainty. They do "
                "not block the local gate, but may affect scanner interpretation "
                "or data flow. No live scanner result is inferred from them.",
                "",
            ]
        )
        for message, count in _summarize(report.type_errors, 10):
            lines.append(f"- {count}x {message}")
        lines.append("")

    return "\n".join(lines)
