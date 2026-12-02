# ScanLink — Malicious Phishing URL Screener & Risk Analyzer

> **A Complete, Explainable College Mini-Project Prototype for Cybersecurity and URL Risk Analysis**  
> *Ready for live demonstration, project evaluation, and modular expansion.*

---

## 1. Project Overview

**ScanLink** is a full-stack, rule-based web application and Chrome Extension that analyzes website URLs to assess the likelihood of phishing deception. Rather than acting as a black-box scanner or querying third-party paid threat feeds, ScanLink extracts **13 verifiable lexical and structural characteristics** directly from the URL itself and scores them against a transparent, calibrated heuristic model.

### Key Capabilities:
- **Heuristic Risk Scoring (0–100):** Calculates an explainable score categorized into **Low (0–24)**, **Medium (25–49)**, **High (50–74)**, and **Critical (75–100)**.
- **Explainable Evidence Breakdown:** Itemizes all 13 indicators with status (Detected / Not Detected), exact score contribution, and plain-English security rationale.
- **Safe by Design (Zero-SSRF):** Performs zero active network connections to scanned targets, completely protecting the host from Server-Side Request Forgery (SSRF) and malicious script execution.
- **Manifest V3 Chrome Extension:** Enables one-click risk screening of the active browser tab directly from the toolbar popup and injects warning banners on high-risk sites.
- **Persistent Scan History:** Stores all past scans in a local SQLite database that persists across server restarts.
- **Analytics & History Management:** Features search by hostname, category filtering, multi-column sorting, statistical cards, single-record deletion, clear-all confirmation, and sanitized CSV export.
- **Academic Disclaimer:** Discloses that assessments are heuristic indicators, not absolute guarantees of safety.

---

## 2. Technology Stack

- **Backend:** Python 3 (Flask framework & Flask-CORS)
- **Database:** SQLite (persisted locally via `database/phishguard.db`)
- **Frontend Structure:** Semantic HTML5
- **Frontend Styling:** Vanilla CSS3 (clean academic layout, restrained accents, responsive design)
- **Frontend & Extension Logic:** Vanilla JavaScript (ES6+ async `fetch`, XSS escaping, dynamic DOM updates, Manifest V3 `chrome.tabs` API)
- **Testing:** Pytest / Python standard `unittest`

---

## 3. Project Folder Structure

```text
mini/
├── app.py                            # Main Flask web application & REST routes
├── requirements.txt                  # Python dependencies (Flask, flask-cors, pytest)
├── README.md                         # Project documentation & setup instructions
├── analyzer/                         # Core URL analysis package
│   ├── __init__.py                   # Package exports
│   ├── config.py                     # Central configuration for weights and thresholds
│   ├── url_features.py               # Safe URL normalization & 13-feature extractor
│   ├── risk_scoring.py               # Reproducible scoring & summary generator
│   └── content_analyzer_interface.py # Modular interface & SSRF-safe architecture for Phase 2
├── chrome-extension/                 # Manifest V3 Google Chrome Extension
│   ├── manifest.json                 # Extension permissions & metadata
│   ├── popup.html                    # Extension popup UI
│   ├── popup.js                      # Active tab URL reader & Flask API client
│   └── content.js                    # On-page warning banner injector
├── database/                         # SQLite database storage layer
│   ├── __init__.py                   # Database exports
│   └── db.py                         # SQLite schema, queries, CRUD, and statistics
├── templates/                        # Jinja2 HTML5 templates
│   ├── index.html                    # Main URL scanner with dynamic result panel
│   ├── history.html                  # Scan history dashboard with filters & analytics
│   └── result.html                   # Standalone permanent link report page
├── static/                           # Client-side static assets
│   ├── css/
│   │   └── style.css                 # Clean, responsive college mini-project styles
│   └── js/
│       └── app.js                    # Vanilla JS form submission, chips, & API actions
├── tests/                            # Automated test suite
│   ├── test_analyzer.py              # Unit tests for 13 indicators & scoring
│   └── test_history.py               # Database persistence & Flask route tests
└── docs/                             # Academic documentation
    ├── methodology.md                # In-depth security analysis & scoring formulas
    └── future_improvements.md        # 4-week development roadmap

```

---

## 4. Step-by-Step Windows & VS Code Setup Guide

Follow these simple instructions to launch ScanLink on a Windows computer using PowerShell.

### Step 1: Open the Project in VS Code / Antigravity IDE

1. Launch **Visual Studio Code** (or **Antigravity IDE**).
2. Click **File > Open Folder...** and select the project directory:
```text
C:\Users\<YourUser>\OneDrive\Desktop\mini

```


3. Open the built-in terminal by pressing `Ctrl + ` ` (Backtick) or selecting **Terminal > New Terminal**.

### Step 2: Create a Python Virtual Environment

In the PowerShell terminal, run:

```powershell
python -m venv venv

```

*(If `python` is not in your global path, use `py -m venv venv` or the full path to `python.exe`)*.

### Step 3: Activate the Virtual Environment

```powershell
.\venv\Scripts\Activate.ps1

```

> **Troubleshooting Execution Policy Error:**
> If PowerShell displays `File ... Activate.ps1 cannot be loaded because running scripts is disabled on this system`, run this command once and try activating again:
> ```powershell
> Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
> 
> ```
> 
> 

### Step 4: Install Dependencies

```powershell
pip install -r requirements.txt

```

### Step 5: Start the Flask Web Server

```powershell
python app.py

```

You will see output similar to:

```text
- Serving Flask app 'app'
- Debug mode: on
- Running on [http://127.0.0.1:5000](http://127.0.0.1:5000)

```

### Step 6: Open the Website in Your Browser

Open your web browser (Chrome, Edge, Firefox) and navigate to:

```text
[http://127.0.0.1:5000](http://127.0.0.1:5000)

```

### Step 7: Load the ScanLink Chrome Extension (Optional)

1. Open `chrome://extensions` in Google Chrome and toggle **Developer mode** ON.
2. Click **Load unpacked** and select the `chrome-extension/` folder inside your project directory.
3. Pin **ScanLink** to your browser toolbar and click it on any open webpage while `app.py` is running.

---

## 5. Running the Automated Test Suite

ScanLink includes a comprehensive test suite with 23 automated tests covering all 13 indicators, URL parsing edge cases, database persistence, and Flask HTTP endpoints.

To run all tests with verbose output:

```powershell
.\venv\Scripts\python.exe -m pytest -v tests/

```

### Expected Output:

```text
tests/test_analyzer.py::TestURLAnalyzer::test_brand_impersonation PASSED
tests/test_analyzer.py::TestURLAnalyzer::test_empty_input PASSED
tests/test_analyzer.py::TestURLAnalyzer::test_encoded_characters_url PASSED
tests/test_analyzer.py::TestURLAnalyzer::test_malformed_url PASSED
tests/test_analyzer.py::TestURLAnalyzer::test_many_subdomains PASSED
tests/test_analyzer.py::TestURLAnalyzer::test_normal_https_url PASSED
tests/test_analyzer.py::TestURLAnalyzer::test_punycode_internationalized_domain PASSED
tests/test_analyzer.py::TestURLAnalyzer::test_reproducibility PASSED
tests/test_analyzer.py::TestURLAnalyzer::test_suspicious_file_extension PASSED
tests/test_analyzer.py::TestURLAnalyzer::test_suspicious_ip_address_url PASSED
tests/test_analyzer.py::TestURLAnalyzer::test_suspicious_path_keywords PASSED
tests/test_analyzer.py::TestURLAnalyzer::test_uncommon_port PASSED
tests/test_analyzer.py::TestURLAnalyzer::test_userinfo_at_symbol_url PASSED
tests/test_history.py::TestDatabaseAndHistory::test_clear_all_history PASSED
tests/test_history.py::TestDatabaseAndHistory::test_delete_individual_scan PASSED
tests/test_history.py::TestDatabaseAndHistory::test_repeated_scans_persistence PASSED
tests/test_history.py::TestDatabaseAndHistory::test_save_and_retrieve_scan PASSED
tests/test_history.py::TestDatabaseAndHistory::test_search_and_filter PASSED
tests/test_history.py::TestDatabaseAndHistory::test_statistics_aggregation PASSED
tests/test_history.py::TestFlaskRoutes::test_api_analyze_empty_url PASSED
tests/test_history.py::TestFlaskRoutes::test_api_analyze_valid_url PASSED
tests/test_history.py::TestFlaskRoutes::test_export_csv_endpoint PASSED
tests/test_history.py::TestFlaskRoutes::test_index_page PASSED
============================= 23 passed in 0.48s ==============================

```

---

## 6. Demonstration Guide for College Project Evaluation

When demonstrating ScanLink to your project guide, use the built-in **"Try Example URLs"** chips on the home page to showcase distinct attack vectors:

1. **Legitimate Portal (`https://www.paypal.com/signin`):**
* **Score:** 10/100 (Low Risk)
* Demonstrates that official domains matching registered brand apexes are not falsely flagged.


2. **Raw IP Address Host (`http://192.168.1.100/secure-login/verify.php`):**
* **Score:** 52/100 (High Risk)
* Triggers direct IPv4 host (+22 pts), missing HTTPS (+10 pts), and urgency keyword `'verify'` (+10 pts).


3. **Brand Impersonation (`http://paypal.com.account-verify.tk/login`):**
* **Score:** 77/100 (Critical Risk)
* Triggers targeted brand spoofing (+25 pts), multiple hyphens in domain (+12 pts), social-engineering keyword (+10 pts), and excessive subdomains.


4. **Homograph Punycode (`https://xn--pple-43d.com/support`):**
* **Score:** 28/100 (Medium Risk)
* Triggers the Punycode (`xn--`) IDN substitution heuristic (+18 pts).


5. **Standard HTTPS Link (`https://github.com/explore`):**
* **Score:** 0/100 (Low Risk)
* Clean baseline validation showing zero false positives.



---

## 7. Future Language Extensions (C, C++, and Java)

While ScanLink is currently implemented in **Python with Flask** for rapid development, accessibility, and clean collegiate evaluation, the following realistic architectures illustrate how other languages can be incorporated in future phases:

* **C++ (High-Throughput Feature Extraction Engine):**
* High-traffic gateways (e.g. enterprise firewalls or email filters) process millions of URLs per minute.
* A C++ core compiled with `pybind11` or Cython can replace the Python string/regex parsing routines, executing URL tokenization, Levenshtein brand distance matching, and Punycode parsing at native memory speeds (100,000+ URLs/second).


* **C (Standalone Embedded Parsing Utility):**
* A strict RFC 3986 URL parsing utility written in ANSI C with zero third-party dependencies can be compiled into a lightweight native binary or shared library (`.dll` / `.so`).
* This utility can be embedded in resource-constrained IoT security gateways or micro-routers.


* **Java (Cross-Platform Client / Android Integration):**
* A Java desktop client using JavaFX or a mobile Android application can consume ScanLink's REST endpoints (`/api/analyze`).
* On Android, the Java application can register as a default link previewer or Accessibility Service to screen incoming SMS links and chat messages before the browser opens them.



*(Note: The current prototype runs entirely on Python 3 Flask without requiring external compilers).*

---

## 8. Research Inspiration

ScanLink draws inspiration from recent academic research on explainable phishing URL detection (2025–2026), including:

> *Roopalakshmi (2025). "'Think Before You Click'—Malicious URL Detection in Cybersecurity: A Systematic Review and Research Roadmap," IEEE Access, vol. 13, pp. 154305–154325.*
> *H. Trikilis et al. (2026). "Eliciting Least-to-Most Reasoning for Phishing URL Detection," arXiv:2601.20270.*

Key research-aligned principles implemented in ScanLink:

1. **Explainable Scoring:** Moves away from opaque binary labels to clear, itemized evidence across 13 rules.
2. **Observational Honesty:** Clearly bounds what is checked (lexical URL heuristics) and what is not checked (unfetched HTML and uninspected SSL certs).
3. **Safe Sandboxing (Zero-SSRF):** Adheres to strict boundaries that eliminate Server-Side Request Forgery (SSRF) and untrusted code execution.

---

## 9. Team Credits

**Department of Information Technology — Zeal College of Engineering and Research (ZCOER), Pune (AY 2026–27)**

* **Nikhil Santosh Raut (IT2359):** Scanner Page, 3-Tier Architecture & 13-Indicator Lexical Heuristic Engine
* **Vardhan Rana (IT2355):** Manifest V3 Chrome Extension & Interactive Frontend Breakdown
* **Samarth Jaju (IT2357):** SQLite3 Database (`phishguard.db`), Scan History, Sanitized CSV Export & `pytest` Suite
* **Project Guide:** Prof. Amol Jadhav | **Coordinator:** Prof. Pallavi Shinde

---

## 10. Troubleshooting & FAQ

* **Port 5000 Already in Use:**
If another process is using port 5000, start Flask on port 5050:
```powershell
python -c "from app import app; app.run(port=5050, debug=True)"

```


* **Database Reset:**
To completely reset the database to a fresh state, simply delete `database/phishguard.db`. The application will automatically regenerate an empty, indexed database on the next run.
* **ModuleNotFoundError:**
Make sure your virtual environment is activated (`(venv)` appears in your terminal prompt) and that you ran `pip install -r requirements.txt`.

---

## 11. Academic Disclaimer

*ScanLink is an educational student mini-project created for engineering coursework demonstration. Risk scores represent heuristic assessments based on lexical URL features, not a legal or commercial guarantee that a website is benign or malicious.*
