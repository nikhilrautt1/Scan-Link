"""
Tests for PhishGuard Database Persistence & Application Routes
Validates scan saving, retrieval, filtering, deletion, statistics, and Flask endpoints.
"""

import os
import tempfile
import unittest
import json
import database.db
from app import app
from database.db import (
    init_db,
    save_scan,
    get_recent_scans,
    get_scan_by_id,
    delete_scan,
    clear_all_scans,
    get_scan_statistics,
)
from analyzer.risk_scoring import analyze_url


class TestDatabaseAndHistory(unittest.TestCase):
    """Tests for SQLite persistence layer and CRUD operations."""

    def setUp(self):
        # Create an isolated temporary SQLite database for test execution
        self.temp_db_fd, self.temp_db_path = tempfile.mkstemp(suffix=".db")
        os.close(self.temp_db_fd)
        init_db(self.temp_db_path)

    def tearDown(self):
        try:
            if os.path.exists(self.temp_db_path):
                os.remove(self.temp_db_path)
        except OSError:
            pass

    def test_save_and_retrieve_scan(self):
        """Saving a scan should persist it with an ID and timestamp."""
        res = analyze_url("https://www.example.com")
        saved = save_scan(res, db_path=self.temp_db_path)
        
        self.assertIn("id", saved)
        self.assertIn("created_at", saved)
        
        fetched = get_scan_by_id(saved["id"], db_path=self.temp_db_path)
        self.assertIsNotNone(fetched)
        self.assertEqual(fetched["hostname"], "www.example.com")
        self.assertEqual(fetched["risk_category"], "Low")
        self.assertEqual(len(fetched["indicators"]), 13)

    def test_repeated_scans_persistence(self):
        """Scanning the same URL multiple times should create discrete historical records."""
        url = "http://192.168.1.50/login"
        res = analyze_url(url)
        
        save_scan(res, db_path=self.temp_db_path)
        save_scan(res, db_path=self.temp_db_path)
        
        scans = get_recent_scans(limit=10, db_path=self.temp_db_path)
        self.assertEqual(len(scans), 2)

    def test_delete_individual_scan(self):
        """Deleting a scan by ID should remove it from the database."""
        res = analyze_url("https://www.test-site.org")
        saved = save_scan(res, db_path=self.temp_db_path)
        
        self.assertTrue(delete_scan(saved["id"], db_path=self.temp_db_path))
        self.assertIsNone(get_scan_by_id(saved["id"], db_path=self.temp_db_path))

    def test_clear_all_history(self):
        """Clearing all history should empty the database table."""
        res1 = analyze_url("https://site-one.com")
        res2 = analyze_url("https://site-two.com")
        save_scan(res1, db_path=self.temp_db_path)
        save_scan(res2, db_path=self.temp_db_path)
        
        deleted_count = clear_all_scans(db_path=self.temp_db_path)
        self.assertEqual(deleted_count, 2)
        
        scans = get_recent_scans(db_path=self.temp_db_path)
        self.assertEqual(len(scans), 0)

    def test_search_and_filter(self):
        """History queries should support filtering by search keyword and risk category."""
        res_low = analyze_url("https://normal-domain.com")
        res_high = analyze_url("http://paypal.com.phish-domain.tk/login")
        
        save_scan(res_low, db_path=self.temp_db_path)
        save_scan(res_high, db_path=self.temp_db_path)
        
        # Filter by search
        results = get_recent_scans(search="phish-domain", db_path=self.temp_db_path)
        self.assertEqual(len(results), 1)
        self.assertIn("phish-domain", results[0]["hostname"])

        # Filter by category
        low_results = get_recent_scans(category="Low", db_path=self.temp_db_path)
        self.assertEqual(len(low_results), 1)
        self.assertEqual(low_results[0]["risk_category"], "Low")

    def test_statistics_aggregation(self):
        """get_scan_statistics should aggregate counts and compute average score."""
        res1 = analyze_url("https://clean-example.com")
        res2 = analyze_url("http://192.168.1.1/login")
        
        save_scan(res1, db_path=self.temp_db_path)
        save_scan(res2, db_path=self.temp_db_path)
        
        stats = get_scan_statistics(db_path=self.temp_db_path)
        self.assertEqual(stats["total_scans"], 2)
        self.assertGreaterEqual(stats["avg_score"], 0)

    def test_client_source_stored_and_retrieved(self):
        """save_scan should persist client_source and default to 'Web UI' if omitted."""
        res = analyze_url("https://example.com/test1")
        saved_default = save_scan(res, db_path=self.temp_db_path)
        self.assertEqual(saved_default.get("client_source"), "Web UI")

        fetched_default = get_scan_by_id(saved_default["id"], db_path=self.temp_db_path)
        self.assertEqual(fetched_default.get("client_source"), "Web UI")

        # Custom source (e.g. Chrome Extension)
        saved_ext = save_scan(res, db_path=self.temp_db_path, client_source="Chrome Extension")
        self.assertEqual(saved_ext.get("client_source"), "Chrome Extension")

        fetched_ext = get_scan_by_id(saved_ext["id"], db_path=self.temp_db_path)
        self.assertEqual(fetched_ext.get("client_source"), "Chrome Extension")



class TestFlaskRoutes(unittest.TestCase):
    """End-to-end HTTP endpoint tests using Flask test client with isolated database."""

    def setUp(self):
        app.config["TESTING"] = True
        self.temp_db_fd, self.temp_db_path = tempfile.mkstemp(suffix="_routes_test.db")
        os.close(self.temp_db_fd)
        init_db(self.temp_db_path)
        self.original_db = database.db.DEFAULT_DB_PATH
        database.db.DEFAULT_DB_PATH = self.temp_db_path
        self.client = app.test_client()

    def tearDown(self):
        database.db.DEFAULT_DB_PATH = self.original_db
        try:
            if os.path.exists(self.temp_db_path):
                os.remove(self.temp_db_path)
        except OSError:
            pass

    def test_index_page(self):
        """Index page should load successfully with HTTP 200."""
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"ScanLink", response.data)

    def test_api_analyze_valid_url(self):
        """API analyze endpoint should return JSON analysis with score and indicators."""
        response = self.client.post(
            "/api/analyze",
            json={"url": "https://www.github.com/explore"},
            content_type="application/json"
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertIn("risk_score", data)
        self.assertIn("risk_category", data)
        self.assertEqual(data["hostname"], "www.github.com")

    def test_api_analyze_empty_url(self):
        """API analyze with empty URL should return 400 error."""
        response = self.client.post(
            "/api/analyze",
            json={"url": ""},
            content_type="application/json"
        )
        self.assertEqual(response.status_code, 400)
        data = response.get_json()
        self.assertIn("error", data)

    def test_export_csv_endpoint(self):
        """Export CSV endpoint should return a downloadable CSV response."""
        response = self.client.get("/export-csv")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "text/csv")
        self.assertIn("attachment; filename=phishguard_scan_history.csv", response.headers.get("Content-Disposition", ""))

    def test_api_analyze_url_too_long(self):
        """API analyze should reject URLs longer than 2,048 characters with 400 error."""
        long_url = "https://example.com/" + "a" * 2050
        response = self.client.post(
            "/api/analyze",
            json={"url": long_url},
            content_type="application/json"
        )
        self.assertEqual(response.status_code, 400)
        data = response.get_json()
        self.assertIn("error", data)
        self.assertIn("2,048", data["error"])

    def test_export_csv_formula_injection_sanitization(self):
        """Export CSV should prefix formulas starting with =, +, -, @, \\t, \\r with a single quote."""
        malicious_record = {
            "submitted_url": "=SUM(1,2)",
            "normalized_url": "https://example.com",
            "hostname": "+malicious-host.com",
            "risk_score": 50,
            "risk_category": "High",
            "indicators": [{"name": "Test", "status": "detected"}],
            "summary": "@alert('xss')",
        }
        save_scan(malicious_record)
        response = self.client.get("/export-csv")
        self.assertEqual(response.status_code, 200)
        csv_text = response.get_data(as_text=True)
        # Verify sanitization prefixing
        self.assertIn("'=SUM(1,2)", csv_text)
        self.assertIn("'+malicious-host.com", csv_text)
        self.assertIn("'@alert('xss')", csv_text)


    def test_api_analyze_with_custom_source(self):
        """API analyze should capture source from JSON payload."""
        response = self.client.post(
            "/api/analyze",
            json={"url": "https://github.com/test", "source": "Chrome Extension"},
            content_type="application/json"
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data.get("client_source"), "Chrome Extension")

    def test_export_csv_includes_source_column(self):
        """Export CSV must include 'Source / User' header and the client source values."""
        sample = {
            "submitted_url": "https://source-test.org",
            "normalized_url": "https://source-test.org/",
            "hostname": "source-test.org",
            "risk_score": 10,
            "risk_category": "Low",
            "indicators": [],
            "summary": "Source test",
        }
        save_scan(sample, client_source="Network Client")
        response = self.client.get("/export-csv")
        self.assertEqual(response.status_code, 200)
        csv_text = response.get_data(as_text=True)
        self.assertIn("Source / User", csv_text)
        self.assertIn("Network Client", csv_text)

    def test_api_analyze_cors_headers(self):
        """API endpoints should return CORS Access-Control-Allow-Origin header."""
        response = self.client.post(
            "/api/analyze",
            json={"url": "https://example.com"},
            headers={"Origin": "https://chrome-extension-origin.com"},
            content_type="application/json"
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("Access-Control-Allow-Origin", response.headers)

    def test_download_extension_zip(self):
        """GET /download-extension should return a valid in-memory ZIP archive containing the extension files."""
        import io
        import zipfile

        response = self.client.get("/download-extension")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "application/zip")
        self.assertIn(
            "ScanLink-Chrome-Extension.zip",
            response.headers.get("Content-Disposition", "")
        )

        # Inspect zip contents in memory
        zip_bytes = io.BytesIO(response.data)
        with zipfile.ZipFile(zip_bytes, "r") as zf:
            namelist = zf.namelist()
            self.assertIn("manifest.json", namelist)
            self.assertIn("popup.html", namelist)
            self.assertIn("popup.js", namelist)
            self.assertIn("content.js", namelist)
            # Ensure no hidden files starting with . are included
            for name in namelist:
                self.assertFalse(any(part.startswith(".") for part in name.split("/")))


if __name__ == "__main__":
    unittest.main()
