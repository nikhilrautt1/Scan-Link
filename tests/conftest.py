"""
Pytest configuration and isolation fixtures for ScanLink.
Ensures automated test runs never mutate or pollute the live database/phishguard.db file.
"""

import os
import tempfile
import pytest
import database.db
from database.db import init_db


@pytest.fixture(autouse=True, scope="session")
def isolate_live_database():
    """
    Session-wide fixture that redirects database.db.DEFAULT_DB_PATH
    to an isolated temporary SQLite database for all test runs,
    preventing any test records from polluting the live database/phishguard.db.
    """
    temp_fd, temp_db_path = tempfile.mkstemp(suffix="_session_test.db")
    os.close(temp_fd)
    
    original_db_path = database.db.DEFAULT_DB_PATH
    database.db.DEFAULT_DB_PATH = temp_db_path
    
    # Initialize the schema in the temporary test database
    init_db(temp_db_path)
    
    yield temp_db_path
    
    # Restore original path and clean up temporary database file
    database.db.DEFAULT_DB_PATH = original_db_path
    try:
        if os.path.exists(temp_db_path):
            os.remove(temp_db_path)
    except OSError:
        pass

