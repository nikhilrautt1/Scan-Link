"""
PhishGuard Database Package
Provides persistent SQLite storage for scan history and analytical statistics.
"""

from .db import (
    init_db,
    save_scan,
    get_recent_scans,
    get_scan_by_id,
    delete_scan,
    clear_all_scans,
    get_scan_statistics,
    DEFAULT_DB_PATH,
)

__all__ = [
    "init_db",
    "save_scan",
    "get_recent_scans",
    "get_scan_by_id",
    "delete_scan",
    "clear_all_scans",
    "get_scan_statistics",
    "DEFAULT_DB_PATH",
]
