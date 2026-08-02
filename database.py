import sqlite3
import json
from typing import Dict, List, Optional


class BinaryDatabase:
    """Database manager for storing binary analysis results."""

    def __init__(self, db_path: str = "binary_analysis.db"):
        self.db_path = db_path
        self._conn = sqlite3.connect(db_path)
        self._conn.execute("PRAGMA foreign_keys = ON")
        self.init_database()

    def _cursor(self):
        """Return a cursor from the persistent connection."""
        return self._conn.cursor()

    def init_database(self):
        """Initialize the database with required tables."""
        cursor = self._cursor()

        # Binary metadata table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS binaries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_path TEXT UNIQUE NOT NULL,
                file_name TEXT NOT NULL,
                file_size INTEGER,
                file_hash TEXT,
                architecture TEXT,
                format TEXT,
                entry_point TEXT,
                main_function TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                analysis_status TEXT DEFAULT 'pending'
            )
        """)

        # Functions table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS functions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                binary_id INTEGER,
                function_name TEXT,
                address TEXT NOT NULL,
                size INTEGER,
                disassembly TEXT,
                ai_analysis TEXT,
                function_purpose TEXT,
                security_vulnerabilities TEXT,
                confidence_score REAL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (binary_id) REFERENCES binaries (id)
            )
        """)

        # Vulnerabilities table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS vulnerabilities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                function_id INTEGER,
                vulnerability_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                description TEXT,
                recommendation TEXT,
                confidence_score REAL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (function_id) REFERENCES functions (id)
            )
        """)

        self._conn.commit()

    def add_binary(self, file_path: str, metadata: Dict) -> int:
        """Add or update a binary in the database and return its ID.

        On conflict (same file_path), deletes old function and vulnerability
        records before updating to prevent orphaned rows.
        """
        cursor = self._cursor()

        # Check for existing binary at this path
        cursor.execute("SELECT id FROM binaries WHERE file_path = ?", (file_path,))
        existing = cursor.fetchone()

        if existing:
            binary_id = existing[0]
            # Clean up old analysis data to prevent orphaned rows
            cursor.execute(
                """
                DELETE FROM vulnerabilities WHERE function_id IN (
                    SELECT id FROM functions WHERE binary_id = ?
                )
            """,
                (binary_id,),
            )
            cursor.execute("DELETE FROM functions WHERE binary_id = ?", (binary_id,))
            # Update existing record
            cursor.execute(
                """
                UPDATE binaries
                SET file_name = ?, file_size = ?, file_hash = ?,
                    architecture = ?, format = ?, entry_point = ?,
                    main_function = ?, analysis_status = 'pending'
                WHERE id = ?
            """,
                (
                    metadata.get("file_name", ""),
                    metadata.get("file_size", 0),
                    metadata.get("file_hash", ""),
                    metadata.get("architecture", ""),
                    metadata.get("format", ""),
                    metadata.get("entry_point", None),
                    metadata.get("main_function", None),
                    binary_id,
                ),
            )
            self._conn.commit()
            return binary_id
        else:
            cursor.execute(
                """
                INSERT INTO binaries
                (file_path, file_name, file_size, file_hash, architecture, format, entry_point, main_function)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
                (
                    file_path,
                    metadata.get("file_name", ""),
                    metadata.get("file_size", 0),
                    metadata.get("file_hash", ""),
                    metadata.get("architecture", ""),
                    metadata.get("format", ""),
                    metadata.get("entry_point", None),
                    metadata.get("main_function", None),
                ),
            )
            self._conn.commit()
            return cursor.lastrowid

    def add_function(self, binary_id: int, function_data: Dict) -> int:
        """Add a function to the database and return its ID."""
        cursor = self._cursor()
        function_id = self._insert_function(cursor, binary_id, function_data)
        self._conn.commit()
        return function_id

    @staticmethod
    def _insert_function(cursor, binary_id: int, function_data: Dict) -> int:
        """Insert one function using the caller's transaction."""
        cursor.execute(
            """
            INSERT INTO functions
            (binary_id, function_name, address, size, disassembly, ai_analysis,
             function_purpose, security_vulnerabilities, confidence_score)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
            (
                binary_id,
                function_data.get("name", ""),
                function_data.get("address", ""),
                function_data.get("size", 0),
                function_data.get("disassembly", ""),
                function_data.get("ai_analysis", ""),
                function_data.get("purpose", ""),
                json.dumps(function_data.get("vulnerabilities", [])),
                function_data.get("confidence", 0.0),
            ),
        )
        return cursor.lastrowid

    def add_vulnerability(self, function_id: int, vuln_data: Dict) -> int:
        """Add a vulnerability to the database."""
        cursor = self._cursor()
        vulnerability_id = self._insert_vulnerability(cursor, function_id, vuln_data)
        self._conn.commit()
        return vulnerability_id

    @staticmethod
    def _insert_vulnerability(cursor, function_id: int, vuln_data: Dict) -> int:
        """Insert one vulnerability using the caller's transaction."""
        cursor.execute(
            """
            INSERT INTO vulnerabilities
            (function_id, vulnerability_type, severity, description, recommendation, confidence_score)
            VALUES (?, ?, ?, ?, ?, ?)
        """,
            (
                function_id,
                vuln_data.get("type", ""),
                vuln_data.get("severity", ""),
                vuln_data.get("description", ""),
                vuln_data.get("recommendation", ""),
                vuln_data.get("confidence", 0.0),
            ),
        )
        return cursor.lastrowid

    def add_function_analysis(
        self, binary_id: int, function_data: Dict, vulnerabilities: List[Dict]
    ) -> int:
        """Atomically store a function and every vulnerability found in it.

        Resume logic treats an existing function row as completed coverage, so
        that row must never survive without all of its child vulnerability rows.
        The connection context commits the whole unit on success and rolls it
        back if serialization or any insert fails.
        """
        function_record = dict(function_data)
        function_record["vulnerabilities"] = vulnerabilities

        with self._conn:
            cursor = self._cursor()
            function_id = self._insert_function(cursor, binary_id, function_record)
            for vulnerability in vulnerabilities:
                self._insert_vulnerability(cursor, function_id, vulnerability)
        return function_id

    def get_binary_by_path(self, file_path: str) -> Optional[Dict]:
        """Get binary information by file path."""
        cursor = self._cursor()
        cursor.execute("SELECT * FROM binaries WHERE file_path = ?", (file_path,))
        row = cursor.fetchone()
        if row:
            columns = [desc[0] for desc in cursor.description]
            return dict(zip(columns, row))
        return None

    def get_functions_by_binary(self, binary_id: int) -> List[Dict]:
        """Get all functions for a binary."""
        cursor = self._cursor()
        cursor.execute("SELECT * FROM functions WHERE binary_id = ?", (binary_id,))
        rows = cursor.fetchall()
        columns = [desc[0] for desc in cursor.description]
        return [dict(zip(columns, row)) for row in rows]

    def update_analysis_status(self, binary_id: int, status: str):
        """Update the analysis status of a binary."""
        cursor = self._cursor()
        cursor.execute(
            "UPDATE binaries SET analysis_status = ? WHERE id = ?", (status, binary_id)
        )
        self._conn.commit()

    def update_main_function(self, binary_id: int, main_function: str):
        """Update the main function of a binary."""
        cursor = self._cursor()
        cursor.execute(
            "UPDATE binaries SET main_function = ? WHERE id = ?",
            (main_function, binary_id),
        )
        self._conn.commit()

    def update_entry_point(self, binary_id: int, entry_point: str):
        """Update the entry point of a binary."""
        cursor = self._cursor()
        cursor.execute(
            "UPDATE binaries SET entry_point = ? WHERE id = ?", (entry_point, binary_id)
        )
        self._conn.commit()

    def list_binaries(self) -> List[Dict]:
        """List all binaries with their function counts."""
        cursor = self._cursor()
        cursor.execute("""
            SELECT file_path, file_name, analysis_status, created_at,
                   (SELECT COUNT(*) FROM functions WHERE binary_id = binaries.id) as func_count
            FROM binaries ORDER BY created_at DESC
        """)
        rows = cursor.fetchall()
        columns = [desc[0] for desc in cursor.description]
        return [dict(zip(columns, row)) for row in rows]

    def close(self):
        """Close the database connection."""
        if self._conn:
            self._conn.close()
            self._conn = None
