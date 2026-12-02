"""
PhishGuard - SQLite Database Storage Layer
Provides persistent scan history, parameterized queries, filtering, and statistical aggregation.
Thread-safe and persists across application restarts.
"""

import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple

DEFAULT_DB_PATH = os.path.join(os.path.dirname(__file__), "phishguard.db")
from contextlib import contextmanager


@contextmanager
def get_db_connection(db_path: Optional[str] = None):
    """Creates, yields, and reliably closes an SQLite database connection."""
    path = db_path or DEFAULT_DB_PATH
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def init_db(db_path: Optional[str] = None) -> None:
    """Initializes the database schema, indexes, and applies safe migrations."""
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_uuid TEXT UNIQUE NOT NULL,
                submitted_url TEXT NOT NULL,
                normalized_url TEXT NOT NULL,
                hostname TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_category TEXT NOT NULL,
                indicators_json TEXT NOT NULL,
                summary TEXT NOT NULL,
                client_source TEXT DEFAULT 'Web UI',
                created_at TEXT NOT NULL
            );
        """)
        # Safe migration: ensure client_source column exists if database table already exists
        cursor.execute("PRAGMA table_info(scans);")
        columns = [col[1] for col in cursor.fetchall()]
        if columns and "client_source" not in columns:
            cursor.execute("ALTER TABLE scans ADD COLUMN client_source TEXT DEFAULT 'Web UI';")

        cursor.execute("CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans (created_at DESC);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_scans_category ON scans (risk_category);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_scans_hostname ON scans (hostname);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_scans_source ON scans (client_source);")
        conn.commit()


def save_scan(data: Dict[str, Any], db_path: Optional[str] = None, client_source: Optional[str] = None) -> Dict[str, Any]:
    """
    Saves an analysis record to the persistent SQLite database.
    Uses parameterized queries and stores indicators as JSON string.
    Returns the persisted record including its primary key ID, client source, and timestamp.
    """
    scan_uuid = str(uuid.uuid4())
    # Format readable UTC timestamp (e.g. 2026-10-09 16:45:00 UTC)
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    
    indicators_json_str = json.dumps(data.get("indicators", []))
    resolved_source = str(client_source or data.get("client_source") or data.get("source") or "Web UI").strip() or "Web UI"
    
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO scans (
                scan_uuid, submitted_url, normalized_url, hostname,
                risk_score, risk_category, indicators_json, summary,
                client_source, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            scan_uuid,
            data.get("submitted_url", ""),
            data.get("normalized_url", ""),
            data.get("hostname", ""),
            int(data.get("risk_score", 0)),
            data.get("risk_category", "Low"),
            indicators_json_str,
            data.get("summary", ""),
            resolved_source,
            now_utc,
        ))
        conn.commit()
        record_id = cursor.lastrowid

    # Return enriched scan dictionary
    saved_record = dict(data)
    saved_record["id"] = record_id
    saved_record["scan_uuid"] = scan_uuid
    saved_record["client_source"] = resolved_source
    saved_record["created_at"] = now_utc
    return saved_record


def get_scan_by_id(scan_id: int, db_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Retrieves a single scan by its integer ID."""
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM scans WHERE id = ?", (scan_id,))
        row = cursor.fetchone()
        if not row:
            return None
        return _row_to_dict(row)


def get_recent_scans(
    limit: int = 10000,
    search: Optional[str] = None,
    category: Optional[str] = None,
    sort_by: str = "date",
    sort_order: str = "desc",
    db_path: Optional[str] = None
) -> List[Dict[str, Any]]:
    """
    Retrieves scans with optional search filtering, category filtering, and sorting.
    Supports high-volume multi-user history queries without arbitrary caps.
    Safely parameterizes all query values.
    """
    query = "SELECT * FROM scans"
    params: List[Any] = []
    where_clauses = []

    if search and search.strip():
        search_term = f"%{search.strip()}%"
        where_clauses.append("(hostname LIKE ? OR submitted_url LIKE ? OR normalized_url LIKE ? OR client_source LIKE ?)")
        params.extend([search_term, search_term, search_term, search_term])

    if category and category.strip() and category.strip().lower() != "all":
        where_clauses.append("risk_category = ?")
        params.append(category.strip().capitalize())

    if where_clauses:
        query += " WHERE " + " AND ".join(where_clauses)

    # Controlled sort order (safelist against SQL injection)
    order_column = "created_at" if sort_by == "date" else "risk_score"
    order_direction = "ASC" if sort_order.lower() == "asc" else "DESC"
    query += f" ORDER BY {order_column} {order_direction}, id DESC LIMIT ?"
    params.append(limit)

    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(query, params)
        rows = cursor.fetchall()
        return [_row_to_dict(row) for row in rows]


def delete_scan(scan_id: int, db_path: Optional[str] = None) -> bool:
    """Deletes a specific scan record by ID. Returns True if deleted."""
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        conn.commit()
        return cursor.rowcount > 0


def clear_all_scans(db_path: Optional[str] = None) -> int:
    """Deletes all scan records from the database. Returns the number of records removed."""
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM scans")
        conn.commit()
        return cursor.rowcount


def get_scan_statistics(db_path: Optional[str] = None) -> Dict[str, Any]:
    """Calculates aggregate statistics for the history dashboard."""
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT 
                COUNT(*) as total_scans,
                SUM(CASE WHEN risk_category = 'Low' THEN 1 ELSE 0 END) as low_count,
                SUM(CASE WHEN risk_category = 'Medium' THEN 1 ELSE 0 END) as medium_count,
                SUM(CASE WHEN risk_category = 'High' THEN 1 ELSE 0 END) as high_count,
                SUM(CASE WHEN risk_category = 'Critical' THEN 1 ELSE 0 END) as critical_count,
                AVG(risk_score) as avg_score
            FROM scans
        """)
        row = cursor.fetchone()
        
        total = row["total_scans"] or 0
        avg_score = round(row["avg_score"] or 0.0, 1)
        
        return {
            "total_scans": total,
            "low_count": row["low_count"] or 0,
            "medium_count": row["medium_count"] or 0,
            "high_count": row["high_count"] or 0,
            "critical_count": row["critical_count"] or 0,
            "avg_score": avg_score,
        }


def _row_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
    """Converts a SQLite row into a clean dictionary with parsed indicators JSON and client source."""
    d = dict(row)
    try:
        d["indicators"] = json.loads(d.get("indicators_json", "[]"))
    except Exception:
        d["indicators"] = []
    if not d.get("client_source"):
        d["client_source"] = "Web UI"
    return d
