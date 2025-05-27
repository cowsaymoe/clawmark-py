#!/usr/bin/env python3
"""
Database utilities for ClawMark
"""

import sys
import json
import sqlite3
import argparse
from pathlib import Path
from database import BinaryDatabase


def export_database_to_json(db_path: str, output_file: str):
    """Export entire database to JSON format."""
    try:
        db = BinaryDatabase(db_path)
        
        with sqlite3.connect(db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            # Get all data
            export_data = {
                'binaries': [],
                'functions': [],
                'vulnerabilities': []
            }
            
            # Export binaries
            cursor.execute('SELECT * FROM binaries')
            for row in cursor.fetchall():
                export_data['binaries'].append(dict(row))
            
            # Export functions
            cursor.execute('SELECT * FROM functions')
            for row in cursor.fetchall():
                export_data['functions'].append(dict(row))
            
            # Export vulnerabilities
            cursor.execute('SELECT * FROM vulnerabilities')
            for row in cursor.fetchall():
                export_data['vulnerabilities'].append(dict(row))
        
        # Write to file
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(export_data, f, indent=2, ensure_ascii=False, default=str)
        
        print(f"✅ Database exported to {output_file}")
        return True
        
    except Exception as e:
        print(f"❌ Export failed: {e}")
        return False


def clean_database(db_path: str, days_old: int = 30):
    """Clean old analysis results from database."""
    try:
        with sqlite3.connect(db_path) as conn:
            cursor = conn.cursor()
            
            # Delete old binaries and cascade
            cursor.execute('''
                DELETE FROM vulnerabilities 
                WHERE function_id IN (
                    SELECT f.id FROM functions f
                    JOIN binaries b ON f.binary_id = b.id
                    WHERE datetime(b.created_at) < datetime('now', '-{} days')
                )
            '''.format(days_old))
            
            cursor.execute('''
                DELETE FROM functions 
                WHERE binary_id IN (
                    SELECT id FROM binaries 
                    WHERE datetime(created_at) < datetime('now', '-{} days')
                )
            '''.format(days_old))
            
            cursor.execute('''
                DELETE FROM binaries 
                WHERE datetime(created_at) < datetime('now', '-{} days')
            '''.format(days_old))
            
            changes = conn.total_changes
            conn.commit()
        
        print(f"✅ Cleaned {changes} old records from database")
        return True
        
    except Exception as e:
        print(f"❌ Cleanup failed: {e}")
        return False


def vacuum_database(db_path: str):
    """Vacuum database to reclaim space."""
    try:
        with sqlite3.connect(db_path) as conn:
            conn.execute('VACUUM')
        
        print("✅ Database vacuumed successfully")
        return True
        
    except Exception as e:
        print(f"❌ Vacuum failed: {e}")
        return False


def show_database_stats(db_path: str):
    """Show database statistics."""
    try:
        with sqlite3.connect(db_path) as conn:
            cursor = conn.cursor()
            
            # Get counts
            cursor.execute('SELECT COUNT(*) FROM binaries')
            binary_count = cursor.fetchone()[0]
            
            cursor.execute('SELECT COUNT(*) FROM functions')
            function_count = cursor.fetchone()[0]
            
            cursor.execute('SELECT COUNT(*) FROM vulnerabilities')
            vuln_count = cursor.fetchone()[0]
            
            # Get vulnerability breakdown
            cursor.execute('''
                SELECT severity, COUNT(*) 
                FROM vulnerabilities 
                GROUP BY severity
            ''')
            vuln_breakdown = dict(cursor.fetchall())
            
            # Get file size
            file_size = Path(db_path).stat().st_size if Path(db_path).exists() else 0
            
            print("📊 Database Statistics")
            print("=" * 30)
            print(f"📁 Database file: {db_path}")
            print(f"💾 File size: {file_size:,} bytes")
            print(f"🔬 Binaries analyzed: {binary_count}")
            print(f"⚙️  Functions found: {function_count}")
            print(f"🚨 Vulnerabilities: {vuln_count}")
            
            if vuln_breakdown:
                print("\n🎯 Vulnerability Breakdown:")
                for severity, count in vuln_breakdown.items():
                    print(f"   {severity}: {count}")
        
        return True
        
    except Exception as e:
        print(f"❌ Stats failed: {e}")
        return False


def main():
    """Main utility function."""
    parser = argparse.ArgumentParser(
        description="ClawMark Database Utilities",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    parser.add_argument('--db', default='binary_analysis.db', help='Database file path')
    
    subparsers = parser.add_subparsers(dest='command', help='Available commands')
    
    # Export command
    export_parser = subparsers.add_parser('export', help='Export database to JSON')
    export_parser.add_argument('output', help='Output JSON file')
    
    # Clean command
    clean_parser = subparsers.add_parser('clean', help='Clean old records')
    clean_parser.add_argument('--days', type=int, default=30, help='Days old to keep (default: 30)')
    
    # Vacuum command
    vacuum_parser = subparsers.add_parser('vacuum', help='Vacuum database')
    
    # Stats command
    stats_parser = subparsers.add_parser('stats', help='Show database statistics')
    
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        return
    
    # Check if database exists
    if not Path(args.db).exists():
        print(f"❌ Database file not found: {args.db}")
        sys.exit(1)
    
    try:
        if args.command == 'export':
            success = export_database_to_json(args.db, args.output)
            
        elif args.command == 'clean':
            success = clean_database(args.db, args.days)
            
        elif args.command == 'vacuum':
            success = vacuum_database(args.db)
            
        elif args.command == 'stats':
            success = show_database_stats(args.db)
        
        sys.exit(0 if success else 1)
        
    except KeyboardInterrupt:
        print("\n⚠️  Operation cancelled")
        sys.exit(1)


if __name__ == '__main__':
    main()
