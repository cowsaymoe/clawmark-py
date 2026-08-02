import os
import sys
import logging
import argparse
from typing import List, Dict, Optional
from tqdm import tqdm
import colorama
from colorama import Fore, Style
import json

import manifest
import zeropath_client
from database import BinaryDatabase
from radare_analyzer import RadareAnalyzer
from ai_analyzer import AIAnalyzer
from llm_provider import create_provider
from reconstructor import DEFAULT_MIN_FUNCTION_SIZE, Reconstructor
from dotenv import load_dotenv


class ClawMarkAnalyzer:
    """Main application class for automated binary reverse engineering."""

    def __init__(
        self, db_path: str = "binary_analysis.db", hf_token: Optional[str] = None
    ):
        self.db = BinaryDatabase(db_path)
        self.radare = RadareAnalyzer()
        self.max_function_size = int(os.getenv("MAX_FUNCTION_SIZE", "10000"))
        self.min_function_size = int(
            os.getenv("MIN_FUNCTION_SIZE", str(DEFAULT_MIN_FUNCTION_SIZE))
        )

        # Build LLM provider from env config
        provider_name = os.getenv("AI_PROVIDER", "huggingface")
        api_key = os.getenv("AI_API_KEY") or hf_token or os.getenv("HUGGINGFACE_TOKEN")
        base_url = os.getenv("AI_BASE_URL")
        # Left as None unless explicitly set, so each provider can apply its own
        # default. Forcing one number on all of them meant a local model or CLI
        # subprocess inherited a timeout sized for a hosted API and simply
        # never finished.
        timeout_raw = os.getenv("API_TIMEOUT")
        timeout = int(timeout_raw) if timeout_raw else None

        if not api_key and provider_name in ("huggingface", "openai", "anthropic"):
            raise ValueError(
                "An API key is required. Set AI_API_KEY (or HUGGINGFACE_TOKEN "
                "for the huggingface provider) in your .env file."
            )

        provider = create_provider(
            provider_name,
            api_key=api_key,
            base_url=base_url,
            timeout=timeout,
            cli_path=os.getenv("AI_CLI_PATH"),
        )
        self.ai_analyzer = AIAnalyzer(
            model_name=os.getenv("AI_MODEL"), provider=provider
        )

        # Setup logging
        self.setup_logging()
        self.logger = logging.getLogger(__name__)

        # Initialize colorama for colored output
        colorama.init()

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

    def analyze_binary(self, file_path: str, force_reanalyze: bool = False) -> bool:
        """Analyze a binary file completely."""
        try:
            file_path = os.path.abspath(file_path)

            if not os.path.exists(file_path):
                self.logger.error(f"File not found: {file_path}")
                return False

            print(f"{Fore.CYAN}🔍 Starting analysis of: {file_path}{Style.RESET_ALL}")

            # Check if binary already analyzed
            existing_binary = self.db.get_binary_by_path(file_path)
            if existing_binary and not force_reanalyze:
                if existing_binary["analysis_status"] == "completed":
                    print(
                        f"{Fore.YELLOW}⚠️  Binary already analyzed. Use --force to reanalyze.{Style.RESET_ALL}"
                    )
                    return True

            # Open binary with radare2
            if not self.radare.open_binary(file_path):
                self.logger.error("Failed to open binary with radare2")
                return False

            # Extract binary metadata
            print(f"{Fore.BLUE}📊 Extracting binary metadata...{Style.RESET_ALL}")
            binary_info = self.radare.get_binary_info(file_path)

            if not binary_info:
                self.logger.error("Failed to extract binary information")
                return False

            # Add or update binary in database
            binary_id = self.db.add_binary(file_path, binary_info)
            self.db.update_analysis_status(binary_id, "analyzing")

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
                self.db.update_analysis_status(binary_id, "completed")
                return True

            print(f"{Fore.GREEN}✅ Found {len(functions)} functions{Style.RESET_ALL}")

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

            analyzed_count = 0
            for func in tqdm(functions, desc="Analyzing functions", unit="func"):
                try:
                    success = self._analyze_single_function(binary_id, func)
                    if success:
                        analyzed_count += 1
                except Exception as e:
                    self.logger.error(
                        f"Failed to analyze function {func.get('name', 'unknown')}: {e}"
                    )
                    continue

            # Update analysis status
            self.db.update_analysis_status(binary_id, "completed")

            print(f"{Fore.GREEN}🎉 Analysis completed!{Style.RESET_ALL}")
            print(
                f"   ✅ Successfully analyzed {analyzed_count}/{len(functions)} functions"
            )

            # Display summary
            self._display_analysis_summary(binary_id)

            return True

        except Exception as e:
            self.logger.error(f"Analysis failed: {e}")
            return False
        finally:
            self.radare.close()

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

            # Merge basic info with detailed info
            func_data = {**func_info, **func_details}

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

            # Save to database
            function_id = self.db.add_function(binary_id, final_func_data)

            # Save individual vulnerabilities
            for vuln in ai_result.get("vulnerabilities", []):
                self.db.add_vulnerability(function_id, vuln)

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
        decompiler: str = "auto",
        no_rename: bool = False,
        no_rewrite: bool = False,
        single_file: bool = False,
        force: bool = False,
        min_function_size: Optional[int] = None,
    ) -> bool:
        """Reconstruct a binary into a SAST-scanner-friendly source project."""
        if output_dir is None:
            binary_name = os.path.splitext(os.path.basename(file_path))[0]
            output_dir = f"{binary_name}_reconstructed"

        reconstructor = Reconstructor(self.radare, self.ai_analyzer)
        return reconstructor.run(
            file_path=file_path,
            output_dir=output_dir,
            decompiler=decompiler,
            no_rename=no_rename,
            no_rewrite=no_rewrite,
            single_file=single_file,
            force=force,
            max_function_size=self.max_function_size,
            min_function_size=(
                self.min_function_size
                if min_function_size is None
                else min_function_size
            ),
        )

    def scan_binary(
        self,
        file_path: str,
        output_dir: Optional[str] = None,
        sarif_path: Optional[str] = None,
        decompiler: str = "auto",
        no_rename: bool = False,
        single_file: bool = False,
        force: bool = False,
        strict: bool = False,
        no_upload: bool = False,
        min_function_size: Optional[int] = None,
    ) -> bool:
        """Reconstruct a binary and submit the recovered source to ZeroPath SAST.

        The AI rewrite pass is mandatory here. Without it the output is raw
        decompiler text, which parses badly and wastes a scan; the pipeline
        aborts rather than uploading it.
        """
        binary_name = os.path.splitext(os.path.basename(file_path))[0]
        if output_dir is None:
            output_dir = f"{binary_name}_reconstructed"
        if sarif_path is None:
            sarif_path = f"{binary_name}.sarif"

        # Fail before spending money on LLM calls if the upload cannot succeed.
        if not no_upload:
            try:
                zeropath_client.require_zeropath_cli()
            except zeropath_client.ZeroPathCliNotFound as e:
                print(f"{Fore.RED}{e}{Style.RESET_ALL}")
                return False

        reconstructor = Reconstructor(self.radare, self.ai_analyzer)
        reconstructed = reconstructor.run(
            file_path=file_path,
            output_dir=output_dir,
            decompiler=decompiler,
            no_rename=no_rename,
            no_rewrite=False,
            single_file=single_file,
            force=force,
            max_function_size=self.max_function_size,
            min_function_size=(
                self.min_function_size
                if min_function_size is None
                else min_function_size
            ),
            require_rewrite=True,
            require_parseable=strict,
        )
        if not reconstructed:
            return False

        if no_upload:
            print(
                f"{Fore.YELLOW}Skipping upload (--no-upload). Project is at "
                f"{output_dir}{Style.RESET_ALL}"
            )
            return True

        return self.upload_project(output_dir, sarif_path)

    def upload_project(
        self, project_dir: str, sarif_path: Optional[str] = None
    ) -> bool:
        """Package an existing reconstruction and scan it with ZeroPath."""
        provenance = self._read_manifest_provenance(project_dir)
        binary_name = provenance.get("file_name", os.path.basename(project_dir))
        if sarif_path is None:
            sarif_path = f"{os.path.splitext(binary_name)[0]}.sarif"

        try:
            commit = zeropath_client.package_project(
                project_dir, binary_name, provenance.get("sha256", "")
            )
            print(
                f"{Fore.BLUE}Packaged {project_dir} at commit {commit[:12]}{Style.RESET_ALL}"
            )

            print(
                f"{Fore.BLUE}Uploading to ZeroPath and waiting for the scan...{Style.RESET_ALL}"
            )
            result = zeropath_client.scan(project_dir, sarif_path)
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

    def list_analyzed_binaries(self):
        """List all analyzed binaries in the database."""
        try:
            results = self.db.list_binaries()

            if not results:
                print(f"{Fore.YELLOW}📭 No binaries found in database{Style.RESET_ALL}")
                return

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

        except Exception as e:
            self.logger.error(f"Failed to list binaries: {e}")


def main():
    """Main entry point."""
    load_dotenv()
    parser = argparse.ArgumentParser(
        description="ClawMark - AI-Powered Binary Reverse Engineering Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python clawmark.py analyze /path/to/binary.exe
  python clawmark.py analyze /path/to/binary.exe --force
  python clawmark.py export /path/to/binary.exe
  python clawmark.py reconstruct /path/to/binary.exe
  python clawmark.py reconstruct /path/to/binary.exe --output ./out/ --no-rename
  python clawmark.py reconstruct /path/to/binary.exe --single-file --force
  python clawmark.py scan /path/to/binary.exe
  python clawmark.py scan /path/to/binary.exe --sarif results.sarif --strict
  python clawmark.py upload ./binary_reconstructed --sarif results.sarif
  python clawmark.py list
        """,
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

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
        "--output", "-o", help="Output directory (default: <binary>_reconstructed/)"
    )
    recon_parser.add_argument(
        "--decompiler",
        default="auto",
        choices=["auto", "pdc", "pdd", "pdg"],
        help="Radare2 decompiler to use (default: auto)",
    )
    recon_parser.add_argument(
        "--no-rename",
        action="store_true",
        help="Skip AI renaming, output raw decompiled code",
    )
    recon_parser.add_argument(
        "--no-rewrite",
        action="store_true",
        help="Skip AI code rewrite and type inference (faster, lower quality)",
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
        "--output", "-o", help="Output directory (default: <binary>_reconstructed/)"
    )
    scan_parser.add_argument(
        "--sarif", help="Where to write scan results (default: <binary>.sarif)"
    )
    scan_parser.add_argument(
        "--decompiler",
        default="auto",
        choices=["auto", "pdc", "pdd", "pdg"],
        help="Radare2 decompiler to use (default: auto)",
    )
    scan_parser.add_argument(
        "--no-rename",
        action="store_true",
        help="Skip AI renaming (the AI rewrite pass is always required for scans)",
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
        "--strict",
        action="store_true",
        help="Fail instead of uploading when any emitted source file does not parse",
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

    args = parser.parse_args()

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
                min_function_size=args.min_function_size,
            )
            sys.exit(0 if success else 1)

        elif args.command == "upload":
            success = analyzer.upload_project(args.project_dir, args.sarif)
            sys.exit(0 if success else 1)

        elif args.command == "list":
            analyzer.list_analyzed_binaries()

    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW}⚠️  Operation cancelled by user{Style.RESET_ALL}")
        sys.exit(1)
    except Exception as e:
        print(f"{Fore.RED}❌ Error: {e}{Style.RESET_ALL}")
        sys.exit(1)


if __name__ == "__main__":
    main()
