"""
PhishGuard - Malicious Phishing URL Screener & Risk Analyzer
Main Flask Application Server
College Mini-Project Demonstration
"""

import csv
import io
import json
import os
import secrets
import zipfile
from flask import (
    Flask,
    render_template,
    request,
    jsonify,
    redirect,
    url_for,
    flash,
    Response,
    send_file,
)

# 1. ADD THIS IMPORT HERE
from flask_cors import CORS

from analyzer.url_features import URLValidationError
from analyzer.risk_scoring import analyze_url
from database.db import (
    init_db,
    save_scan,
    get_recent_scans,
    get_scan_by_id,
    delete_scan,
    clear_all_scans,
    get_scan_statistics,
)

# Initialize Flask application
app = Flask(__name__)

# 2. ADD THIS CORS LINE DIRECTLY UNDER APP INITIALIZATION
CORS(app, resources={r"/api/*": {"origins": "*"}})

app.secret_key = os.environ.get("PHISHGUARD_SECRET_KEY") or secrets.token_hex(32)

# Initialize database tables on application startup
with app.app_context():
    init_db()


@app.route("/")
def index():
    """Renders the main scanning page with recent scans preview."""
    recent_scans = get_recent_scans(limit=5)
    stats = get_scan_statistics()
    return render_template("index.html", recent_scans=recent_scans, stats=stats)


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    """
    JSON API endpoint for scanning a URL.
    Used by the Vanilla JS frontend for dynamic, asynchronous scanning.
    """
    data = request.get_json(silent=True) or {}
    raw_url = data.get("url", "").strip()
    
    if not raw_url:
        return jsonify({"error": "Please enter a website URL to analyze."}), 400

    if len(raw_url) > 2048:
        return jsonify({"error": "URL exceeds maximum permitted length of 2,048 characters."}), 400

    # Capture caller source from JSON payload or fallback to client remote IP address
    client_source = data.get("source") or data.get("client_source") or request.remote_addr or "Web UI"

    try:
        result = analyze_url(raw_url)
        saved = save_scan(result, client_source=str(client_source).strip())
        return jsonify(saved), 200
    except URLValidationError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        app.logger.error("Scan error: %s", exc)
        return jsonify({"error": f"Analysis encountered an unexpected error: {str(exc)}"}), 500


@app.route("/analyze", methods=["POST"])
def form_analyze():
    """
    Standard HTML Form submission fallback.
    Analyzes the submitted URL and redirects to the permalink result page.
    """
    raw_url = request.form.get("url", "").strip()
    if not raw_url:
        flash("Please enter a URL to analyze.", "error")
        return redirect(url_for("index"))

    if len(raw_url) > 2048:
        flash("URL exceeds maximum permitted length of 2,048 characters.", "error")
        return redirect(url_for("index"))

    # Capture caller source or client remote IP address
    client_source = request.form.get("source") or request.remote_addr or "Web UI"

    try:
        result = analyze_url(raw_url)
        saved = save_scan(result, client_source=str(client_source).strip())
        return redirect(url_for("view_result", scan_id=saved["id"]))
    except URLValidationError as exc:
        flash(str(exc), "error")
        return redirect(url_for("index"))
    except Exception as exc:
        app.logger.error("Scan error: %s", exc)
        flash(f"Analysis failed: {str(exc)}", "error")
        return redirect(url_for("index"))


@app.route("/result/<int:scan_id>")
def view_result(scan_id):
    """Renders a standalone result report page for a specific scan ID."""
    scan = get_scan_by_id(scan_id)
    if not scan:
        flash("The requested scan report could not be found.", "error")
        return redirect(url_for("index"))
    return render_template("result.html", scan=scan)


@app.route("/history")
def history():
    """Renders the full scan history page with filtering, sorting, and management."""
    search = request.args.get("search", "").strip()
    category = request.args.get("category", "").strip()
    sort_by = request.args.get("sort_by", "date")
    sort_order = request.args.get("sort_order", "desc")

    scans = get_recent_scans(
        limit=10000,
        search=search,
        category=category,
        sort_by=sort_by,
        sort_order=sort_order
    )
    stats = get_scan_statistics()

    return render_template(
        "history.html",
        scans=scans,
        stats=stats,
        search=search,
        category=category,
        sort_by=sort_by,
        sort_order=sort_order
    )


@app.route("/api/scans", methods=["GET"])
def api_get_scans():
    """JSON API to fetch filtered scan records."""
    search = request.args.get("search", "").strip()
    category = request.args.get("category", "").strip()
    sort_by = request.args.get("sort_by", "date")
    sort_order = request.args.get("sort_order", "desc")
    limit = int(request.args.get("limit", 10000))

    scans = get_recent_scans(
        limit=limit,
        search=search,
        category=category,
        sort_by=sort_by,
        sort_order=sort_order
    )
    return jsonify({"scans": scans})


@app.route("/api/scans/<int:scan_id>", methods=["DELETE"])
def api_delete_scan(scan_id):
    """Deletes an individual scan by ID."""
    success = delete_scan(scan_id)
    if success:
        return jsonify({"success": True, "message": "Scan record deleted."})
    return jsonify({"error": "Scan record not found or could not be deleted."}), 404


@app.route("/api/scans/clear", methods=["POST"])
def api_clear_all():
    """Clears all scan history from the database."""
    deleted_count = clear_all_scans()
    return jsonify({
        "success": True,
        "deleted_count": deleted_count,
        "message": f"Successfully deleted {deleted_count} scan records."
    })


@app.route("/api/stats", methods=["GET"])
def api_stats():
    """Returns current statistical counts."""
    stats = get_scan_statistics()
    return jsonify(stats)


def sanitize_csv_field(val):
    """
    Sanitizes string fields against CSV/formula injection in spreadsheet applications.
    Prefixes a single quote (') if the string begins with '=', '+', '-', '@', '\t', or '\r'.
    """
    if val is None:
        return ""
    if isinstance(val, str):
        if val and val[0] in ("=", "+", "-", "@", "\t", "\r"):
            return f"'{val}"
    return val


@app.route("/export-csv")
def export_csv():
    """Exports all persistent scan history as a downloadable CSV file."""
    scans = get_recent_scans(limit=10000)
    
    output = io.StringIO()
    writer = csv.writer(output)
    
    # Write CSV Header
    writer.writerow([
        "Scan ID",
        "Timestamp (UTC)",
        "Submitted URL",
        "Normalized URL",
        "Hostname",
        "Risk Score (0-100)",
        "Risk Category",
        "Detected Indicators Count",
        "Source / User",
        "Summary Assessment"
    ])
    
    for s in scans:
        indicators = s.get("indicators", [])
        if isinstance(indicators, str):
            try:
                indicators = json.loads(indicators)
            except Exception:
                indicators = []
        elif not isinstance(indicators, list):
            indicators = []

        detected_count = len([
            ind for ind in indicators
            if isinstance(ind, dict) and ind.get("status") == "detected"
        ])

        writer.writerow([
            s.get("id"),
            s.get("created_at"),
            sanitize_csv_field(s.get("submitted_url", "")),
            sanitize_csv_field(s.get("normalized_url", "")),
            sanitize_csv_field(s.get("hostname", "")),
            s.get("risk_score"),
            s.get("risk_category"),
            detected_count,
            sanitize_csv_field(s.get("client_source", "Web UI")),
            sanitize_csv_field(s.get("summary", ""))
        ])
        
    csv_data = output.getvalue()
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=phishguard_scan_history.csv"}
    )


@app.route("/download-extension")
def download_extension():
    """
    Zips the chrome-extension/ directory in memory using io.BytesIO and zipfile.ZipFile,
    ignoring hidden files starting with '.', and serves the archive as a one-click download.
    """
    extension_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "chrome-extension")
    if not os.path.isdir(extension_dir):
        flash("Chrome Extension folder not found on server.", "error")
        return redirect(url_for("index"))

    memory_file = io.BytesIO()
    with zipfile.ZipFile(memory_file, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for root, dirs, files in os.walk(extension_dir):
            # Ignore hidden directories (e.g. .git)
            dirs[:] = [d for d in dirs if not d.startswith(".")]
            for file in files:
                if file.startswith("."):
                    continue
                file_path = os.path.join(root, file)
                rel_path = os.path.relpath(file_path, extension_dir)
                zf.write(file_path, arcname=rel_path)

    memory_file.seek(0)
    return send_file(
        memory_file,
        mimetype="application/zip",
        as_attachment=True,
        download_name="ScanLink-Chrome-Extension.zip"
    )


if __name__ == "__main__":
    # Run development server on port 5000 bound to 0.0.0.0 for LAN / multi-user access
    app.run(host="0.0.0.0", port=5000, debug=True)
