from __future__ import annotations

import os
import sys
import hashlib
import logging
import argparse
from typing import TYPE_CHECKING, List, Dict, Optional
import json

if TYPE_CHECKING:
    from clawmark.backends.radare2 import RadareAnalyzer

from clawmark.reconstruction import manifest
from clawmark import zeropath as zeropath_client
from clawmark.database import BinaryDatabase
from clawmark.llm.analyzer import AIAnalyzer
from clawmark.llm.provider import create_provider
from clawmark.llm.configuration import validate_provider_settings
from clawmark.reconstruction.writer import DEFAULT_MIN_FUNCTION_SIZE, Reconstructor
from clawmark.backends.base import BACKENDS, DEFAULT_BACKEND, select_backend
from clawmark.backends.symbol_files import (
    SYMBOL_MODES,
    SymbolOptions,
)


def find_dotenv(*args, **kwargs):
    from dotenv import find_dotenv as find

    return find(*args, **kwargs)


def load_dotenv(*args, **kwargs):
    from dotenv import load_dotenv as load

    return load(*args, **kwargs)


def default_reconstruction_dir(file_path: str) -> str:
    """Keep each binary's reconstruction together under the output directory."""
    binary_name = os.path.splitext(os.path.basename(file_path))[0]
    return os.path.join("output", f"{binary_name}_reconstructed")


class ClawMarkAnalyzer:
    """Main application class for automated binary reverse engineering."""

    def __init__(
        self, db_path: str = "binary_analysis.db", hf_token: Optional[str] = None
    ):
        global Fore, Style
        import colorama
        from colorama import Fore, Style

        # Commands such as upload and raw reconstruction do not use SQLite or
        # an LLM. Construct those dependencies only when a command actually
        # reaches them, so unrelated configuration cannot make the command fail.
        self._db_path = db_path
        self._db: Optional[BinaryDatabase] = None
        self._hf_token = hf_token
        self._ai_analyzer: Optional[AIAnalyzer] = None
        self._radare: Optional[RadareAnalyzer] = None
        self._max_function_size: Optional[int] = None
        self._min_function_size: Optional[int] = None
        self._enable_deep_analysis: Optional[bool] = None

        # Setup logging
        self.setup_logging()
        self.logger = logging.getLogger(__name__)

        # Initialize colorama for colored output
        colorama.init()

    @property
    def db(self) -> BinaryDatabase:
        """Open the analysis database on first use."""
        if self._db is None:
            self._db = BinaryDatabase(self._db_path)
        return self._db

    @property
    def radare(self) -> RadareAnalyzer:
        """Construct the radare2 adapter only for commands that inspect a binary."""
        if self._radare is None:
            from clawmark.backends.radare2 import RadareAnalyzer

            self._radare = RadareAnalyzer()
        return self._radare

    @radare.setter
    def radare(self, value: RadareAnalyzer):
        """Allow an explicit analyzer to be supplied by callers and tests."""
        self._radare = value

    @staticmethod
    def _integer_setting(name: str, default: int) -> int:
        """Read an integer setting when the command that consumes it starts."""
        raw = os.getenv(name)
        if raw is None or not raw.strip():
            return default
        try:
            return int(raw)
        except ValueError as e:
            raise ValueError(f"{name} must be an integer, got {raw!r}") from e

    @property
    def max_function_size(self) -> int:
        """Largest function sent for analysis, loaded lazily from the environment."""
        if self._max_function_size is None:
            self._max_function_size = self._integer_setting("MAX_FUNCTION_SIZE", 10000)
        return self._max_function_size

    @max_function_size.setter
    def max_function_size(self, value: int):
        self._max_function_size = value

    @property
    def min_function_size(self) -> int:
        """Smallest reconstructed function, loaded lazily from the environment."""
        if self._min_function_size is None:
            self._min_function_size = self._integer_setting(
                "MIN_FUNCTION_SIZE", DEFAULT_MIN_FUNCTION_SIZE
            )
        return self._min_function_size

    @min_function_size.setter
    def min_function_size(self, value: int):
        self._min_function_size = value

    @property
    def enable_deep_analysis(self) -> bool:
        """Whether analyze mode asks radare2 for its extended analysis passes."""
        if self._enable_deep_analysis is None:
            self._enable_deep_analysis = os.getenv(
                "ENABLE_DEEP_ANALYSIS", "true"
            ).lower() in ("1", "true", "yes", "on")
        return self._enable_deep_analysis

    @enable_deep_analysis.setter
    def enable_deep_analysis(self, value: bool):
        self._enable_deep_analysis = value

    @property
    def ai_analyzer(self) -> AIAnalyzer:
        """Build the configured model provider only for commands that need it."""
        if self._ai_analyzer is not None:
            return self._ai_analyzer

        provider_name = os.getenv("AI_PROVIDER", "huggingface")
        api_key = (
            os.getenv("AI_API_KEY") or self._hf_token or os.getenv("HUGGINGFACE_TOKEN")
        )
        base_url = os.getenv("AI_BASE_URL")
        # Left as None unless explicitly set, so each provider can apply its own
        # default. Forcing one number on all of them meant a local model or CLI
        # subprocess inherited a timeout sized for a hosted API and simply
        # never finished.
        timeout_raw = os.getenv("API_TIMEOUT")
        timeout = int(timeout_raw) if timeout_raw else None

        validate_provider_settings(
            provider_name,
            api_key,
            base_url,
            timeout,
            os.getenv("AI_CLI_PATH"),
            require_huggingface_key=True,
        )

        provider = create_provider(
            provider_name,
            api_key=api_key,
            base_url=base_url,
            timeout=timeout,
            cli_path=os.getenv("AI_CLI_PATH"),
        )
        model_name = os.getenv("AI_MODEL")
        if model_name:
            self._ai_analyzer = AIAnalyzer(model_name=model_name, provider=provider)
        else:
            self._ai_analyzer = AIAnalyzer(provider=provider)
        return self._ai_analyzer

    def setup_logging(self):
        """Setup logging configuration."""
        log_level = os.getenv("LOG_LEVEL", "INFO").upper()
        logging.basicConfig(
            level=getattr(logging, log_level, logging.INFO),
            format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
            handlers=[
                logging.FileHandler("clawmark.log"),
                logging.StreamHandler(sys.stdout),
            ],
        )

    @staticmethod
    def _file_sha256(file_path: str) -> str:
        """Hash a binary without loading the whole file into memory."""
        digest = hashlib.sha256()
        with open(file_path, "rb") as binary:
            for chunk in iter(lambda: binary.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def analyze_binary(self, file_path: str, force_reanalyze: bool = False) -> bool:
        """Analyze a binary file completely."""
        binary_id = None
        analyzed_count = 0
        retained_count = 0
        size_skipped_count = 0
        resume_existing = False
        try:
            file_path = os.path.abspath(file_path)

            if not os.path.isfile(file_path):
                self.logger.error(f"File not found: {file_path}")
                return False

            print(f"{Fore.CYAN}🔍 Starting analysis of: {file_path}{Style.RESET_ALL}")

            # Check if binary already analyzed
            existing_binary = self.db.get_binary_by_path(file_path)
            if existing_binary and not force_reanalyze:
                unchanged = existing_binary.get("file_hash") == self._file_sha256(
                    file_path
                )
                if existing_binary["analysis_status"] == "completed" and unchanged:
                    print(
                        f"{Fore.YELLOW}⚠️  Binary already analyzed. Use --force to reanalyze.{Style.RESET_ALL}"
                    )
                    return True

                if not unchanged:
                    self.logger.info(
                        "Binary contents changed at %s; starting a fresh analysis",
                        file_path,
                    )
                else:
                    # Resume an incomplete run in place. BinaryDatabase.add_binary
                    # deliberately replaces prior function rows, so calling it
                    # here would discard and repeat successful, expensive work.
                    resume_existing = True

            # Open binary with radare2
            if not self.radare.open_binary(file_path, deep=self.enable_deep_analysis):
                self.logger.error("Failed to open binary with radare2")
                return False

            # Extract binary metadata
            print(f"{Fore.BLUE}📊 Extracting binary metadata...{Style.RESET_ALL}")
            binary_info = self.radare.get_binary_info(file_path)

            if not binary_info:
                self.logger.error("Failed to extract binary information")
                return False

            print(f"{Fore.GREEN}✅ Binary metadata extracted{Style.RESET_ALL}")
            print(f"   📁 File: {binary_info.get('file_name', 'Unknown')}")
            print(f"   📏 Size: {binary_info.get('file_size', 0)} bytes")
            print(f"   🏗️  Architecture: {binary_info.get('architecture', 'Unknown')}")
            print(f"   📦 Format: {binary_info.get('format', 'Unknown')}")
            print(f"   🎯 Entry Point: {binary_info.get('entry_point', 'Unknown')}")

            # Get functions list
            print(f"{Fore.BLUE}🔧 Extracting functions list...{Style.RESET_ALL}")
            functions = self.radare.get_functions_list()

            if not functions:
                self.logger.warning("No functions found in binary")
                if resume_existing:
                    binary_id = existing_binary["id"]
                    retained_count = len(self.db.get_functions_by_binary(binary_id))
                else:
                    binary_id = self.db.add_binary(file_path, binary_info)
                self.db.update_analysis_status(
                    binary_id, "partial" if retained_count else "failed"
                )
                return False

            print(f"{Fore.GREEN}✅ Found {len(functions)} functions{Style.RESET_ALL}")

            # Parse settings before any operation which replaces old database
            # rows. A bad environment value must fail visibly without erasing a
            # previous analysis.
            function_size_limit = self.max_function_size

            analyzed_addresses = set()
            if resume_existing:
                binary_id = existing_binary["id"]
                analyzed_addresses = {
                    row.get("address")
                    for row in self.db.get_functions_by_binary(binary_id)
                    if row.get("address")
                }
            else:
                binary_id = self.db.add_binary(file_path, binary_info)
            self.db.update_analysis_status(binary_id, "analyzing")

            # Get the main function using list of functions and binary info
            entry_point_addr = (
                binary_info.get("entry_point")
                if binary_info.get("entry_point")
                else None
            )
            main_function_addr = (
                binary_info.get("main_function")
                if binary_info.get("main_function")
                else None
            )

            entry_point = self.get_entrypoint(entry_point_addr, functions)
            main_function = self.get_main_function(main_function_addr, functions)

            print(
                f"{Fore.YELLOW}🔍 Main Function: {main_function.get('name', 'Unknown') if main_function else 'Not found'}{Style.RESET_ALL}"
            )
            if main_function and main_function.get("name"):
                self.db.update_main_function(binary_id, main_function["name"])
            print(
                f"{Fore.YELLOW}🔍 Entry Point Function: {entry_point.get('name', 'Unknown') if entry_point else 'Not found'}{Style.RESET_ALL}"
            )
            if entry_point and entry_point.get("name"):
                self.db.update_entry_point(binary_id, entry_point["name"])

            # Analyze each function
            print(
                f"{Fore.BLUE}🤖 Starting AI analysis of functions...{Style.RESET_ALL}"
            )

            from tqdm import tqdm

            for func in tqdm(functions, desc="Analyzing functions", unit="func"):
                if func.get("address") in analyzed_addresses:
                    retained_count += 1
                    continue

                if func.get("size", 0) > function_size_limit:
                    size_skipped_count += 1
                    self.logger.info(
                        "Skipping %s: size %s exceeds MAX_FUNCTION_SIZE (%s)",
                        func.get("name", "unknown"),
                        func.get("size", 0),
                        function_size_limit,
                    )
                    continue

                try:
                    success = self._analyze_single_function(binary_id, func)
                    if success:
                        analyzed_count += 1
                except Exception as e:
                    self.logger.error(
                        f"Failed to analyze function {func.get('name', 'unknown')}: {e}"
                    )
                    continue

            covered_count = retained_count + analyzed_count
            if covered_count == len(functions):
                status = "completed"
            elif covered_count or size_skipped_count:
                status = "partial"
            else:
                status = "failed"
            self.db.update_analysis_status(binary_id, status)

            if status == "completed":
                print(f"{Fore.GREEN}🎉 Analysis completed!{Style.RESET_ALL}")
            elif status == "partial":
                print(
                    f"{Fore.YELLOW}⚠️  Analysis incomplete; coverage gaps remain."
                    f"{Style.RESET_ALL}"
                )
            else:
                print(f"{Fore.RED}❌ Analysis failed.{Style.RESET_ALL}")
            print(
                f"   Successfully analyzed {covered_count}/{len(functions)} functions"
            )
            if retained_count:
                print(f"   Reused {retained_count} result(s) from the prior run")
            if size_skipped_count:
                print(
                    f"   Skipped {size_skipped_count} function(s) larger than "
                    f"MAX_FUNCTION_SIZE={function_size_limit}"
                )
            failed_count = len(functions) - covered_count - size_skipped_count
            if failed_count:
                print(f"   Failed to analyze {failed_count} function(s)")

            # Display summary
            self._display_analysis_summary(binary_id)

            return status == "completed"

        except Exception as e:
            self.logger.error(f"Analysis failed: {e}")
            if binary_id is not None:
                covered_count = retained_count + analyzed_count
                self.db.update_analysis_status(
                    binary_id, "partial" if covered_count else "failed"
                )
            return False
        finally:
            if self._radare is not None:
                self._radare.close()

    def _analyze_single_function(self, binary_id: int, func_info: Dict) -> bool:
        """Analyze a single function."""
        try:
            # Skip oversized functions
            if func_info.get("size", 0) > self.max_function_size:
                self.logger.info(
                    f"Skipping {func_info.get('name', 'unknown')}: size {func_info['size']} exceeds MAX_FUNCTION_SIZE ({self.max_function_size})"
                )
                return False

            # Get detailed function information including disassembly
            func_details = self.radare.get_function_details(func_info["address"])

            if not func_details:
                return False

            # Detailed r2 output carries the raw symbol again. Keep the
            # canonical, collision-free identity chosen by get_functions_list;
            # otherwise duplicate raw names overwrite their unique database key.
            func_data = {**func_info, **func_details}
            func_data["name"] = func_info["name"]
            func_data["address"] = func_info["address"]

            # Perform AI analysis
            ai_result = self.ai_analyzer.analyze_function(func_data)

            # Combine all analysis results
            final_func_data = {
                "name": func_data.get("name", ""),
                "address": func_data.get("address", ""),
                "size": func_data.get("size", 0),
                "disassembly": func_data.get("disassembly", ""),
                "purpose": ai_result.get("purpose", ""),
                "vulnerabilities": ai_result.get("vulnerabilities", []),
                "ai_analysis": ai_result.get("ai_analysis", ""),
                "confidence": ai_result.get("confidence", 0.0),
            }

            # A persisted function row is the resume marker for this address.
            # Store it and every child finding in one transaction so a failed
            # vulnerability insert cannot make an incomplete result look done.
            self.db.add_function_analysis(
                binary_id,
                final_func_data,
                ai_result.get("vulnerabilities", []),
            )

            return True

        except Exception as e:
            self.logger.error(f"Failed to analyze function: {e}")
            return False

    def _display_analysis_summary(self, binary_id: int):
        """Display a summary of the analysis results."""
        try:
            functions = self.db.get_functions_by_binary(binary_id)

            if not functions:
                return

            print(f"\n{Fore.CYAN}📋 ANALYSIS SUMMARY{Style.RESET_ALL}")
            print("=" * 50)

            # Count vulnerabilities by severity
            vuln_counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
            total_functions = len(functions)
            functions_with_vulns = 0

            for func in functions:
                vulnerabilities = json.loads(func.get("security_vulnerabilities", "[]"))
                if vulnerabilities:
                    functions_with_vulns += 1
                    for vuln in vulnerabilities:
                        severity = vuln.get("severity", "LOW")
                        vuln_counts[severity] = vuln_counts.get(severity, 0) + 1

            print(f"📊 Functions analyzed: {total_functions}")
            print(f"⚠️  Functions with vulnerabilities: {functions_with_vulns}")

            if sum(vuln_counts.values()) > 0:
                print("\n🚨 VULNERABILITY SUMMARY:")
                if vuln_counts["HIGH"] > 0:
                    print(
                        f"   {Fore.RED}🔴 HIGH: {vuln_counts['HIGH']}{Style.RESET_ALL}"
                    )
                if vuln_counts["MEDIUM"] > 0:
                    print(
                        f"   {Fore.YELLOW}🟡 MEDIUM: {vuln_counts['MEDIUM']}{Style.RESET_ALL}"
                    )
                if vuln_counts["LOW"] > 0:
                    print(
                        f"   {Fore.BLUE}🔵 LOW: {vuln_counts['LOW']}{Style.RESET_ALL}"
                    )

            # Show top risky functions
            risky_functions = []
            for func in functions:
                vulnerabilities = json.loads(func.get("security_vulnerabilities", "[]"))
                high_risk_count = sum(
                    1 for v in vulnerabilities if v.get("severity") == "HIGH"
                )
                if high_risk_count > 0:
                    risky_functions.append((func["function_name"], high_risk_count))

            if risky_functions:
                print("\n🎯 TOP RISKY FUNCTIONS:")
                risky_functions.sort(key=lambda x: x[1], reverse=True)
                for func_name, risk_count in risky_functions[:5]:
                    print(
                        f"   {Fore.RED}• {func_name} ({risk_count} high-risk vulnerabilities){Style.RESET_ALL}"
                    )

        except Exception as e:
            self.logger.error(f"Failed to display summary: {e}")

    def reconstruct_binary(
        self,
        file_path: str,
        output_dir: Optional[str] = None,
        decompiler: Optional[str] = None,
        no_rename: bool = False,
        no_rewrite: bool = False,
        single_file: bool = False,
        force: bool = False,
        min_function_size: Optional[int] = None,
        *,
        repair: str = "auto",
        resume: bool = False,
        cache_dir: str = ".clawmark-cache",
        max_llm_calls: int = 100,
        llm_workers: int = 1,
        allow_partial: bool = False,
        backend: str = DEFAULT_BACKEND,
        plan_only: bool = False,
        evidence: str = "basic",
        max_evidence_functions: int = 100,
        symbols: Optional[str] = None,
        symbol_file: Optional[str] = None,
    ) -> bool:
        """Emit and validate C before lazily constructing an AI repair provider."""
        if repair not in ("auto", "off"):
            raise ValueError("repair must be auto or off")
        if output_dir is None:
            output_dir = default_reconstruction_dir(file_path)
        selected = select_backend(backend, decompiler)
        # Default off: applying a PDB currently recovers every name and cuts
        # type errors sharply, but the richer type information also trips
        # shared-header emission gaps that leave a project unvalidated. Until
        # those are closed, enabling symbols stays an explicit choice.
        mode = symbols or os.getenv("SYMBOL_FILES", "off")
        if mode not in SYMBOL_MODES:
            raise ValueError(f"--symbols must be one of {', '.join(SYMBOL_MODES)}")
        if symbol_file and mode == "off":
            raise ValueError("--symbol-file conflicts with --symbols off")
        if selected == "ghidra":
            from clawmark.backends.ghidra import GhidraBackend

            # The pipeline first acquires the binary, then resolves symbols in
            # the backend preparation context before computing cache identity.
            adapter = GhidraBackend(
                cache_dir=cache_dir,
                symbol_options=SymbolOptions(
                    mode=mode,
                    symbol_file=symbol_file,
                    server=os.getenv("SYMBOL_SERVER_URL"),
                    timeout=self._integer_setting("SYMBOL_DOWNLOAD_TIMEOUT", 60),
                ),
            )
        elif symbol_file or mode == "download":
            raise ValueError("Symbol files require --backend ghidra")
        elif selected == "binaryninja":
            from clawmark.backends.binaryninja import BinaryNinjaBackend

            adapter = BinaryNinjaBackend(cache_dir=cache_dir)
        else:
            adapter = self.radare
        reconstructor = Reconstructor(adapter, None)
        return reconstructor.run(
            file_path=file_path,
            output_dir=output_dir,
            decompiler=decompiler or "auto",
            no_rename=no_rename,
            no_rewrite=no_rewrite or repair == "off",
            single_file=single_file,
            force=force,
            min_function_size=self.min_function_size
            if min_function_size is None
            else min_function_size,
            resume=resume,
            cache_dir=cache_dir,
            max_llm_calls=max_llm_calls,
            llm_workers=llm_workers,
            allow_partial=allow_partial,
            ai_factory=lambda: self.ai_analyzer,
            plan_only=plan_only,
            evidence=evidence,
            max_evidence_functions=max_evidence_functions,
        )

    def scan_binary(
        self,
        file_path: str,
        output_dir: Optional[str] = None,
        sarif_path: Optional[str] = None,
        decompiler: Optional[str] = None,
        no_rename: bool = False,
        single_file: bool = False,
        force: bool = False,
        strict: bool = False,
        no_upload: bool = False,
        min_function_size: Optional[int] = None,
        *,
        repair: str = "auto",
        no_rewrite: bool = False,
        resume: bool = False,
        cache_dir: str = ".clawmark-cache",
        max_llm_calls: int = 100,
        llm_workers: int = 1,
        allow_partial: bool = False,
        backend: str = DEFAULT_BACKEND,
        evidence: str = "basic",
        max_evidence_functions: int = 100,
        symbols: Optional[str] = None,
        symbol_file: Optional[str] = None,
        require_naming: bool = False,
    ) -> bool:
        """Reconstruct, then require verified coverage before a ZeroPath upload."""
        if strict and allow_partial:
            raise ValueError("--strict conflicts with --allow-partial")
        if require_naming and no_rename:
            raise ValueError("--require-naming conflicts with --no-rename")
        binary_name = os.path.splitext(os.path.basename(file_path))[0]
        output_dir = output_dir or default_reconstruction_dir(file_path)
        sarif_path = sarif_path or f"{binary_name}.sarif"
        if not no_upload:
            try:
                zeropath_client.require_zeropath_cli()
            except zeropath_client.ZeroPathCliNotFound as error:
                print(str(error))
                return False
        if not self.reconstruct_binary(
            file_path,
            output_dir,
            decompiler,
            no_rename,
            no_rewrite,
            single_file,
            force,
            min_function_size,
            repair=repair,
            resume=resume,
            cache_dir=cache_dir,
            max_llm_calls=max_llm_calls,
            llm_workers=llm_workers,
            allow_partial=allow_partial,
            backend=backend,
            evidence=evidence,
            max_evidence_functions=max_evidence_functions,
            symbols=symbols,
            symbol_file=symbol_file,
        ):
            if not no_upload:
                print("ZeroPath scan skipped: reconstruction did not complete.")
                report = os.path.join(output_dir, "RECONSTRUCTION_REPORT.md")
                if os.path.isfile(report):
                    print(f"See {report} for validation errors and coverage gaps.")
            return False
        if no_upload:
            print(f"Reconstruction retained at {output_dir}; upload disabled")
            return True
        return self.upload_project(
            output_dir,
            sarif_path,
            allow_partial=allow_partial,
            require_naming=require_naming,
        )

    def upload_project(
        self,
        project_dir: str,
        sarif_path: Optional[str] = None,
        *,
        allow_partial: bool = False,
        require_naming: bool = False,
    ) -> bool:
        """Package an existing reconstruction and scan it with ZeroPath."""
        provenance = self._read_manifest_provenance(project_dir)
        binary_name = provenance.get("file_name", os.path.basename(project_dir))
        if sarif_path is None:
            sarif_path = f"{os.path.splitext(binary_name)[0]}.sarif"

        try:
            from clawmark.validation.upload import validate_upload

            with zeropath_client.project_snapshot(project_dir) as snapshot:
                validate_upload(
                    snapshot, allow_partial=allow_partial, require_naming=require_naming
                )
                commit = zeropath_client.package_project(
                    snapshot, binary_name, provenance.get("sha256", "")
                )
                print(
                    f"{Fore.BLUE}Packaged {project_dir} at commit {commit[:12]}{Style.RESET_ALL}"
                )

                print(
                    f"{Fore.BLUE}Uploading to ZeroPath and waiting for the scan...{Style.RESET_ALL}"
                )
                result = zeropath_client.scan(snapshot, sarif_path)
        except (
            zeropath_client.ZeroPathCliNotFound,
            zeropath_client.PackagingError,
            zeropath_client.ScanFailed,
        ) as e:
            print(f"{Fore.RED}{e}{Style.RESET_ALL}")
            return False

        print(
            f"{Fore.GREEN}Scan complete. SARIF written to {result.sarif_path}{Style.RESET_ALL}"
        )
        return True

    @staticmethod
    def _read_manifest_provenance(project_dir: str) -> Dict:
        """Read binary provenance from a project's MANIFEST.json.

        Returns an empty dict when the project predates manifests, so callers
        fall back to directory-derived naming rather than failing outright.
        """
        path = os.path.join(project_dir, manifest.MANIFEST_FILENAME)
        if not os.path.exists(path):
            return {}
        with open(path, encoding="utf-8") as f:
            return json.load(f).get("binary", {})

    def export_report(self, binary_path: str, output_file: str = None):
        """Export analysis results to a JSON report."""
        try:
            binary_path = os.path.abspath(binary_path)
            binary_data = self.db.get_binary_by_path(binary_path)
            if not binary_data:
                print(
                    f"{Fore.RED}❌ Binary not found in database: {binary_path}{Style.RESET_ALL}"
                )
                return False

            functions = self.db.get_functions_by_binary(binary_data["id"])

            # Prepare report data
            report = {
                "binary_info": binary_data,
                "analysis_timestamp": binary_data["created_at"],
                "total_functions": len(functions),
                "functions": [],
            }

            for func in functions:
                func_report = {
                    "name": func["function_name"],
                    "address": func["address"],
                    "size": func["size"],
                    "purpose": func["function_purpose"],
                    "vulnerabilities": json.loads(
                        func.get("security_vulnerabilities", "[]")
                    ),
                    "ai_analysis": func["ai_analysis"],
                    "confidence_score": func["confidence_score"],
                }
                report["functions"].append(func_report)

            # Generate output filename if not provided
            if not output_file:
                binary_name = os.path.basename(binary_path)
                output_file = f"{binary_name}_analysis_report.json"

            # Write report
            with open(output_file, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2, ensure_ascii=False)

            print(f"{Fore.GREEN}✅ Report exported to: {output_file}{Style.RESET_ALL}")
            return True

        except Exception as e:
            self.logger.error(f"Failed to export report: {e}")
            return False

    def _find_function_by_offset(self, offset, functions: List[Dict]) -> Optional[Dict]:
        """Find a function in the list by its offset address."""
        if offset is None:
            return None
        for func in functions:
            func_addr = func.get("offset")
            if func_addr is not None:
                try:
                    if int(func_addr) == int(offset):
                        return func
                except (ValueError, TypeError):
                    if str(func_addr) == str(offset):
                        return func
        return None

    def get_entrypoint(self, entry_offset, functions) -> Optional[Dict]:
        """Get the entry point function from the list of functions."""
        return self._find_function_by_offset(entry_offset, functions)

    def get_main_function(self, main_offset, functions) -> Optional[Dict]:
        """Get the main function from the list of functions."""
        return self._find_function_by_offset(main_offset, functions)

    def list_analyzed_binaries(self) -> bool:
        """List analyzed binaries, propagating database failures to the CLI."""
        results = self.db.list_binaries()

        if not results:
            print(f"{Fore.YELLOW}📭 No binaries found in database{Style.RESET_ALL}")
            return True

        print(f"{Fore.CYAN}📚 ANALYZED BINARIES{Style.RESET_ALL}")
        print("=" * 80)

        for row in results:
            status = row["analysis_status"]
            status_color = Fore.GREEN if status == "completed" else Fore.YELLOW
            print(f"{status_color}• {row['file_name']}{Style.RESET_ALL}")
            print(f"  📁 Path: {row['file_path']}")
            print(f"  📊 Status: {status}")
            print(f"  🔧 Functions: {row['func_count']}")
            print(f"  📅 Analyzed: {row['created_at']}")
            print()
        return True


def main():
    """Main entry point."""
    try:
        load_dotenv(find_dotenv(usecwd=True))
    except ModuleNotFoundError:
        if sys.argv[1:2] != ["doctor"]:
            raise
        # The doctor reports the missing loader and can still inspect the
        # process environment. Do not invent a second .env parser.
    parser = argparse.ArgumentParser(
        prog="clawmark",
        description="ClawMark - AI-Powered Binary Reverse Engineering Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  clawmark analyze /path/to/binary.exe
  clawmark analyze /path/to/binary.exe --force
  clawmark export /path/to/binary.exe
  clawmark reconstruct /path/to/binary.exe
  clawmark reconstruct /path/to/binary.exe --output ./out/ --no-rename
  clawmark reconstruct /path/to/binary.exe --single-file --force
  clawmark scan /path/to/binary.exe
  clawmark scan /path/to/binary.exe --sarif results.sarif --strict
  clawmark upload ./binary_reconstructed --sarif results.sarif
  clawmark list
        """,
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    from clawmark.diagnostics.cli import add_arguments, run as run_doctor

    doctor_parser = subparsers.add_parser(
        "doctor",
        help="Check capabilities, configuration, and optional native readiness",
    )
    add_arguments(doctor_parser)

    default_db = os.getenv("DATABASE_PATH", "binary_analysis.db")

    # Analyze command
    analyze_parser = subparsers.add_parser("analyze", help="Analyze a binary file")
    analyze_parser.add_argument(
        "binary_path", help="Path to the binary file to analyze"
    )
    analyze_parser.add_argument(
        "--force",
        action="store_true",
        help="Force re-analysis of already analyzed binary",
    )
    analyze_parser.add_argument("--db", default=default_db, help="Database file path")
    analyze_parser.add_argument("--hf-token", help="Hugging Face API token")

    # Export command
    export_parser = subparsers.add_parser("export", help="Export analysis results")
    export_parser.add_argument("binary_path", help="Path to the binary file")
    export_parser.add_argument("--output", help="Output file path")
    export_parser.add_argument("--db", default=default_db, help="Database file path")

    # List command
    list_parser = subparsers.add_parser("list", help="List analyzed binaries")
    list_parser.add_argument("--db", default=default_db, help="Database file path")

    # Reconstruct command
    recon_parser = subparsers.add_parser(
        "reconstruct",
        help="Decompile binary into SAST-scanner-friendly source project",
    )
    recon_parser.add_argument(
        "binary_path", help="Path to the binary file to reconstruct"
    )
    recon_parser.add_argument(
        "--output",
        "-o",
        help="Output directory (default: output/<binary>_reconstructed/)",
    )
    recon_parser.add_argument(
        "--decompiler",
        default=None,
        choices=["auto", "pdc", "pdd", "pdg"],
        help="Radare2 plugin; requires --backend radare2 (default for radare2: auto)",
    )
    recon_parser.add_argument(
        "--single-file",
        action="store_true",
        help="Emit a single .c file instead of grouped source files",
    )
    recon_parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite output directory if it exists",
    )
    recon_parser.add_argument(
        "--min-function-size",
        type=int,
        default=None,
        help=(
            "Skip functions smaller than this many bytes "
            f"(default: {DEFAULT_MIN_FUNCTION_SIZE}, or MIN_FUNCTION_SIZE)"
        ),
    )
    recon_parser.add_argument("--db", default=default_db, help="Database file path")
    recon_parser.add_argument("--hf-token", help="Hugging Face API token")

    # Scan command
    scan_parser = subparsers.add_parser(
        "scan",
        help="Reconstruct a binary and scan the recovered source with ZeroPath SAST",
    )
    scan_parser.add_argument("binary_path", help="Path to the binary file to scan")
    scan_parser.add_argument(
        "--output",
        "-o",
        help="Output directory (default: output/<binary>_reconstructed/)",
    )
    scan_parser.add_argument(
        "--sarif", help="Where to write scan results (default: <binary>.sarif)"
    )
    scan_parser.add_argument(
        "--decompiler",
        default=None,
        choices=["auto", "pdc", "pdd", "pdg"],
        help="Radare2 plugin; requires --backend radare2 (default for radare2: auto)",
    )
    scan_parser.add_argument(
        "--single-file",
        action="store_true",
        help="Emit a single .c file instead of grouped source files",
    )
    scan_parser.add_argument(
        "--force", action="store_true", help="Overwrite output directory if it exists"
    )
    scan_parser.add_argument(
        "--no-upload",
        action="store_true",
        help="Reconstruct and validate only; do not send anything to ZeroPath",
    )
    scan_parser.add_argument(
        "--min-function-size",
        type=int,
        default=None,
        help=(
            "Skip functions smaller than this many bytes "
            f"(default: {DEFAULT_MIN_FUNCTION_SIZE}, or MIN_FUNCTION_SIZE)"
        ),
    )
    scan_parser.add_argument("--db", default=default_db, help="Database file path")

    # Upload command
    upload_parser = subparsers.add_parser(
        "upload",
        help="Scan an existing reconstruction with ZeroPath without redoing the work",
    )
    upload_parser.add_argument(
        "project_dir", help="Path to a directory produced by 'reconstruct'"
    )
    upload_parser.add_argument(
        "--sarif", help="Where to write scan results (default: <binary>.sarif)"
    )
    upload_parser.add_argument("--db", default=default_db, help="Database file path")
    for upload_command in (scan_parser, upload_parser):
        upload_command.add_argument(
            "--require-naming",
            action="store_true",
            help="Require completed function/variable naming before uploading to ZeroPath",
        )

    for reconstruction_parser in (recon_parser, scan_parser):
        reconstruction_parser.add_argument(
            "--backend",
            choices=BACKENDS,
            default=DEFAULT_BACKEND,
            help=f"Static analysis backend (default: {DEFAULT_BACKEND}, via PyGhidra)",
        )
        naming = reconstruction_parser.add_mutually_exclusive_group()
        naming.add_argument(
            "--rename",
            dest="no_rename",
            action="store_false",
            help="Enable batched AI function and variable naming (default)",
        )
        naming.add_argument(
            "--no-rename",
            dest="no_rename",
            action="store_true",
            help="Keep recovered names without AI naming requests",
        )
        reconstruction_parser.set_defaults(no_rename=False)
        repairs = reconstruction_parser.add_mutually_exclusive_group()
        repairs.add_argument(
            "--repair",
            choices=["auto", "off"],
            default="auto",
            help="Repair validation failures (default: auto)",
        )
        repairs.add_argument(
            "--no-rewrite", action="store_true", help="Alias for --repair off"
        )
        symbol_files = reconstruction_parser.add_mutually_exclusive_group()
        symbol_files.add_argument(
            "--symbols",
            choices=SYMBOL_MODES,
            default=os.getenv("SYMBOL_FILES", "off"),
            help=(
                "off (default): ignore symbol files. local: use an explicit, "
                "cached, or adjacent PDB whose GUID matches the binary, never "
                "the network. download: also fetch it from the symbol server."
            ),
        )
        symbol_files.add_argument(
            "--no-symbols",
            dest="symbols",
            action="store_const",
            const="off",
            help="Alias for --symbols off",
        )
        reconstruction_parser.add_argument(
            "--symbol-file",
            help="Use this PDB; its GUID must match the binary",
        )
        reconstruction_parser.add_argument(
            "--resume", action="store_true", help="Resume an owned output directory"
        )
        reconstruction_parser.add_argument(
            "--cache-dir",
            default=os.getenv("RECONSTRUCTION_CACHE_DIR", ".clawmark-cache"),
        )
        reconstruction_parser.add_argument(
            "--max-llm-calls", type=int, default=os.getenv("MAX_LLM_CALLS", "100")
        )
        reconstruction_parser.add_argument(
            "--llm-workers", type=int, default=os.getenv("LLM_WORKERS", "1")
        )
        reconstruction_parser.add_argument(
            "--evidence",
            choices=("basic", "selective"),
            default="basic",
            help="Reuse basic evidence or request bounded additional native IL evidence",
        )
        reconstruction_parser.add_argument(
            "--max-evidence-functions",
            type=int,
            default=100,
            help="Maximum selected functions for additional evidence (default: 100)",
        )
        gate = reconstruction_parser.add_mutually_exclusive_group()
        gate.add_argument(
            "--strict",
            action="store_true",
            help="Require validation and complete coverage (default)",
        )
        gate.add_argument(
            "--allow-partial",
            action="store_true",
            help="Explicitly allow incomplete reconstruction/scan coverage",
        )
    recon_parser.add_argument(
        "--plan-only",
        action="store_true",
        help="Emit and validate a deterministic project and repair plan without model calls",
    )
    upload_parser.add_argument(
        "--allow-partial",
        action="store_true",
        help="Allow incomplete or unknown legacy coverage",
    )

    args = parser.parse_args()

    if args.command == "doctor":
        return run_doctor(args)

    if not args.command:
        parser.print_help()
        return

    # Create analyzer instance
    hf_token = getattr(args, "hf_token", None) or os.getenv("HUGGINGFACE_TOKEN")
    analyzer = ClawMarkAnalyzer(db_path=args.db, hf_token=hf_token)

    try:
        if args.command == "analyze":
            success = analyzer.analyze_binary(
                args.binary_path, force_reanalyze=args.force
            )
            sys.exit(0 if success else 1)

        elif args.command == "export":
            success = analyzer.export_report(args.binary_path, args.output)
            sys.exit(0 if success else 1)

        elif args.command == "reconstruct":
            success = analyzer.reconstruct_binary(
                file_path=args.binary_path,
                output_dir=args.output,
                decompiler=args.decompiler,
                no_rename=args.no_rename,
                no_rewrite=args.no_rewrite,
                single_file=args.single_file,
                force=args.force,
                min_function_size=args.min_function_size,
                repair=args.repair,
                resume=args.resume,
                cache_dir=args.cache_dir,
                max_llm_calls=args.max_llm_calls,
                llm_workers=args.llm_workers,
                allow_partial=args.allow_partial,
                backend=args.backend,
                plan_only=args.plan_only,
                evidence=args.evidence,
                max_evidence_functions=args.max_evidence_functions,
                symbols=args.symbols,
                symbol_file=args.symbol_file,
            )
            sys.exit(0 if success else 1)

        elif args.command == "scan":
            success = analyzer.scan_binary(
                file_path=args.binary_path,
                output_dir=args.output,
                sarif_path=args.sarif,
                decompiler=args.decompiler,
                no_rename=args.no_rename,
                single_file=args.single_file,
                force=args.force,
                strict=args.strict,
                no_upload=args.no_upload,
                no_rewrite=args.no_rewrite,
                min_function_size=args.min_function_size,
                repair=args.repair,
                resume=args.resume,
                cache_dir=args.cache_dir,
                max_llm_calls=args.max_llm_calls,
                llm_workers=args.llm_workers,
                allow_partial=args.allow_partial,
                backend=args.backend,
                evidence=args.evidence,
                max_evidence_functions=args.max_evidence_functions,
                symbols=args.symbols,
                symbol_file=args.symbol_file,
                require_naming=args.require_naming,
            )
            sys.exit(0 if success else 1)

        elif args.command == "upload":
            success = analyzer.upload_project(
                args.project_dir,
                args.sarif,
                allow_partial=args.allow_partial,
                require_naming=args.require_naming,
            )
            sys.exit(0 if success else 1)

        elif args.command == "list":
            success = analyzer.list_analyzed_binaries()
            sys.exit(0 if success else 1)

    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW}⚠️  Operation cancelled by user{Style.RESET_ALL}")
        sys.exit(1)
    except Exception as e:
        print(f"{Fore.RED}❌ Error: {e}{Style.RESET_ALL}")
        sys.exit(1)


if __name__ == "__main__":
    raise SystemExit(main())
