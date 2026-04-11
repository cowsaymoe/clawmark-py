import os
import sys
import logging
import argparse
from typing import List, Dict, Optional
from pathlib import Path
from tqdm import tqdm
import colorama
from colorama import Fore, Back, Style
import json

from database import BinaryDatabase
from radare_analyzer import RadareAnalyzer
from ai_analyzer import AIAnalyzer
from dotenv import load_dotenv



class ClawMarkAnalyzer:
    """Main application class for automated binary reverse engineering."""
    
    def __init__(self, db_path: str = "binary_analysis.db", hf_token: Optional[str] = None):
        self.db = BinaryDatabase(db_path)
        self.radare = RadareAnalyzer()
        # if hf_token is None, it will be fetched from environment variable
        if hf_token is None:
            hf_token = os.getenv('HUGGINGFACE_TOKEN')
            if not hf_token:
                raise ValueError("Hugging Face token is required. Set it using the HUGGINGFACE_TOKEN environment variable.")
        self.ai_analyzer = AIAnalyzer(model_name=os.getenv('AI_MODEL'), hf_token=hf_token)
        
        # Setup logging
        self.setup_logging()
        self.logger = logging.getLogger(__name__)
        
        # Initialize colorama for colored output
        colorama.init()
    
    def setup_logging(self):
        """Setup logging configuration."""
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler('clawmark.log'),
                logging.StreamHandler(sys.stdout)
            ]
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
                if existing_binary['analysis_status'] == 'completed':
                    print(f"{Fore.YELLOW}⚠️  Binary already analyzed. Use --force to reanalyze.{Style.RESET_ALL}")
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
            self.db.update_analysis_status(binary_id, 'analyzing')
            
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
                self.db.update_analysis_status(binary_id, 'completed')
                return True
            
            print(f"{Fore.GREEN}✅ Found {len(functions)} functions{Style.RESET_ALL}")

            # Get the main function using list of functions and binary info
            entry_point_addr = binary_info.get('entry_point') if binary_info.get('entry_point') else None
            main_function_addr = binary_info.get('main_function') if binary_info.get('main_function') else None
            
           
            entry_point = self.get_entrypoint(entry_point_addr, functions)
            main_function = self.get_main_function(main_function_addr, functions)
            
            print(f"{Fore.YELLOW}🔍 Main Function: {main_function.get('name', 'Unknown') if main_function else 'Not found'}{Style.RESET_ALL}")
            if main_function and main_function.get('name'):
                self.db.update_main_function(binary_id, main_function['name'])
            print(f"{Fore.YELLOW}🔍 Entry Point Function: {entry_point.get('name', 'Unknown') if entry_point else 'Not found'}{Style.RESET_ALL}")
            if entry_point and entry_point.get('name'):
                self.db.update_entry_point(binary_id, entry_point['name'])

                
            # Analyze each function
            print(f"{Fore.BLUE}🤖 Starting AI analysis of functions...{Style.RESET_ALL}")
            
            analyzed_count = 0
            for func in tqdm(functions, desc="Analyzing functions", unit="func"):
                try:
                    success = self._analyze_single_function(binary_id, func)
                    if success:
                        analyzed_count += 1
                except Exception as e:
                    self.logger.error(f"Failed to analyze function {func.get('name', 'unknown')}: {e}")
                    continue
            
            # Update analysis status
            self.db.update_analysis_status(binary_id, 'completed')
            
            print(f"{Fore.GREEN}🎉 Analysis completed!{Style.RESET_ALL}")
            print(f"   ✅ Successfully analyzed {analyzed_count}/{len(functions)} functions")
            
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
            # Get detailed function information including disassembly
            func_details = self.radare.get_function_details(func_info['address'])
            
            if not func_details:
                return False
            
            # Merge basic info with detailed info
            func_data = {**func_info, **func_details}
            
            # Perform AI analysis
            ai_result = self.ai_analyzer.analyze_function(func_data)
            
            # Combine all analysis results
            final_func_data = {
                'name': func_data.get('name', ''),
                'address': func_data.get('address', ''),
                'size': func_data.get('size', 0),
                'disassembly': func_data.get('disassembly', ''),
                'purpose': ai_result.get('purpose', ''),
                'vulnerabilities': ai_result.get('vulnerabilities', []),
                'ai_analysis': ai_result.get('ai_analysis', ''),
                'confidence': ai_result.get('confidence', 0.0)
            }
            
            # Save to database
            function_id = self.db.add_function(binary_id, final_func_data)
            
            # Save individual vulnerabilities
            for vuln in ai_result.get('vulnerabilities', []):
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
            vuln_counts = {'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
            total_functions = len(functions)
            functions_with_vulns = 0
            
            for func in functions:
                vulnerabilities = json.loads(func.get('security_vulnerabilities', '[]'))
                if vulnerabilities:
                    functions_with_vulns += 1
                    for vuln in vulnerabilities:
                        severity = vuln.get('severity', 'LOW')
                        vuln_counts[severity] = vuln_counts.get(severity, 0) + 1
            
            print(f"📊 Functions analyzed: {total_functions}")
            print(f"⚠️  Functions with vulnerabilities: {functions_with_vulns}")
            
            if sum(vuln_counts.values()) > 0:
                print(f"\n🚨 VULNERABILITY SUMMARY:")
                if vuln_counts['HIGH'] > 0:
                    print(f"   {Fore.RED}🔴 HIGH: {vuln_counts['HIGH']}{Style.RESET_ALL}")
                if vuln_counts['MEDIUM'] > 0:
                    print(f"   {Fore.YELLOW}🟡 MEDIUM: {vuln_counts['MEDIUM']}{Style.RESET_ALL}")
                if vuln_counts['LOW'] > 0:
                    print(f"   {Fore.BLUE}🔵 LOW: {vuln_counts['LOW']}{Style.RESET_ALL}")
            
            # Show top risky functions
            risky_functions = []
            for func in functions:
                vulnerabilities = json.loads(func.get('security_vulnerabilities', '[]'))
                high_risk_count = sum(1 for v in vulnerabilities if v.get('severity') == 'HIGH')
                if high_risk_count > 0:
                    risky_functions.append((func['function_name'], high_risk_count))
            
            if risky_functions:
                print(f"\n🎯 TOP RISKY FUNCTIONS:")
                risky_functions.sort(key=lambda x: x[1], reverse=True)
                for func_name, risk_count in risky_functions[:5]:
                    print(f"   {Fore.RED}• {func_name} ({risk_count} high-risk vulnerabilities){Style.RESET_ALL}")
            
        except Exception as e:
            self.logger.error(f"Failed to display summary: {e}")
    
    def export_report(self, binary_path: str, output_file: str = None):
        """Export analysis results to a JSON report."""
        try:
            binary_data = self.db.get_binary_by_path(binary_path)
            if not binary_data:
                print(f"{Fore.RED}❌ Binary not found in database: {binary_path}{Style.RESET_ALL}")
                return False
            
            functions = self.db.get_functions_by_binary(binary_data['id'])
            
            # Prepare report data
            report = {
                'binary_info': binary_data,
                'analysis_timestamp': binary_data['created_at'],
                'total_functions': len(functions),
                'functions': []
            }
            
            for func in functions:
                func_report = {
                    'name': func['function_name'],
                    'address': func['address'],
                    'size': func['size'],
                    'purpose': func['function_purpose'],
                    'vulnerabilities': json.loads(func.get('security_vulnerabilities', '[]')),
                    'ai_analysis': func['ai_analysis'],
                    'confidence_score': func['confidence_score']
                }
                report['functions'].append(func_report)
            
            # Generate output filename if not provided
            if not output_file:
                binary_name = os.path.basename(binary_path)
                output_file = f"{binary_name}_analysis_report.json"
            
            # Write report
            with open(output_file, 'w', encoding='utf-8') as f:
                json.dump(report, f, indent=2, ensure_ascii=False)
            
            print(f"{Fore.GREEN}✅ Report exported to: {output_file}{Style.RESET_ALL}")
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to export report: {e}")
            return False
        
    def get_entrypoint(self, entry_offset, functions) -> str | None:
        """Get the entry point function name from the list of functions."""
        if entry_offset is not None:
                for func in functions:
                    # Compare as int if possible, otherwise as string
                    func_addr = func.get('offset', None)
                    if func_addr is not None:
                        try:
                            if int(func_addr) == int(entry_offset):
                                entry_point = func
                                return entry_point
                        except Exception:
                            if str(func_addr) == str(entry_offset):
                                entry_point = func
                                return entry_point
        return None
    
    def get_main_function(self, main_offset, functions) -> str | None:
        """Get the main function from the list of functions."""
        if main_offset is not None:
                for func in functions:
                    # Compare as int if possible, otherwise as string
                    func_addr = func.get('offset', None)
                    if func_addr is not None:
                        try:
                            if int(func_addr) == int(main_offset):
                                main_function = func
                                return main_function
                        except Exception:
                            if str(func_addr) == str(main_offset):
                                main_function = func
                                return main_function
        return None

    def list_analyzed_binaries(self):
        """List all analyzed binaries in the database."""
        try:
            import sqlite3
            with sqlite3.connect(self.db.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT file_path, file_name, analysis_status, created_at,
                           (SELECT COUNT(*) FROM functions WHERE binary_id = binaries.id) as func_count
                    FROM binaries ORDER BY created_at DESC
                ''')
                
                results = cursor.fetchall()
                
                if not results:
                    print(f"{Fore.YELLOW}📭 No binaries found in database{Style.RESET_ALL}")
                    return
                
                print(f"{Fore.CYAN}📚 ANALYZED BINARIES{Style.RESET_ALL}")
                print("=" * 80)
                
                for row in results:
                    file_path, file_name, status, created_at, func_count = row
                    status_color = Fore.GREEN if status == 'completed' else Fore.YELLOW
                    print(f"{status_color}• {file_name}{Style.RESET_ALL}")
                    print(f"  📁 Path: {file_path}")
                    print(f"  📊 Status: {status}")
                    print(f"  🔧 Functions: {func_count}")
                    print(f"  📅 Analyzed: {created_at}")
                    print()
                    
        except Exception as e:
            self.logger.error(f"Failed to list binaries: {e}")


def main():
    load_dotenv()
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="ClawMark - AI-Powered Binary Reverse Engineering Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python clawmark.py analyze /path/to/binary.exe
  python clawmark.py analyze /path/to/binary.exe --force
  python clawmark.py export /path/to/binary.exe
  python clawmark.py list
        """
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Available commands')
    
    # Analyze command
    analyze_parser = subparsers.add_parser('analyze', help='Analyze a binary file')
    analyze_parser.add_argument('binary_path', help='Path to the binary file to analyze')
    analyze_parser.add_argument('--force', action='store_true', help='Force re-analysis of already analyzed binary')
    analyze_parser.add_argument('--db', default='binary_analysis.db', help='Database file path')
    analyze_parser.add_argument('--hf-token', help='Hugging Face API token')
    
    # Export command
    export_parser = subparsers.add_parser('export', help='Export analysis results')
    export_parser.add_argument('binary_path', help='Path to the binary file')
    export_parser.add_argument('--output', help='Output file path')
    export_parser.add_argument('--db', default='binary_analysis.db', help='Database file path')
    
    # List command
    list_parser = subparsers.add_parser('list', help='List analyzed binaries')
    list_parser.add_argument('--db', default='binary_analysis.db', help='Database file path')
    
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        return
    
    # Create analyzer instance
    hf_token = getattr(args, 'hf_token', None) or os.getenv('HUGGINGFACE_TOKEN')
    analyzer = ClawMarkAnalyzer(db_path=args.db, hf_token=hf_token)
    
    try:
        if args.command == 'analyze':
            success = analyzer.analyze_binary(args.binary_path, force_reanalyze=args.force)
            sys.exit(0 if success else 1)
            
        elif args.command == 'export':
            success = analyzer.export_report(args.binary_path, args.output)
            sys.exit(0 if success else 1)
            
        elif args.command == 'list':
            analyzer.list_analyzed_binaries()
            
    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW}⚠️  Operation cancelled by user{Style.RESET_ALL}")
        sys.exit(1)
    except Exception as e:
        print(f"{Fore.RED}❌ Error: {e}{Style.RESET_ALL}")
        sys.exit(1)


if __name__ == '__main__':
    main()
