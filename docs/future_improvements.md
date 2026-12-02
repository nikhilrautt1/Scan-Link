# PhishGuard — Four-Week Development Roadmap & Expansion Plan

This document outlines a structured, 4-week engineering plan for extending PhishGuard from an academic prototype into an advanced, multimodal cybersecurity analysis system.

---

## 1. Current State vs. Planned Capabilities

| Capability | Current Status (Prototype) | Target Milestone |
| :--- | :--- | :--- |
| **URL Lexical Heuristics (13 Indicators)** | Fully Implemented & Tested | Complete |
| **Reproducible Scoring (0–100)** | Fully Implemented & Tested | Complete |
| **SQLite Persistent Scan History** | Fully Implemented & Tested | Complete |
| **Search, Filter, Sorting, CSV Export** | Fully Implemented & Tested | Complete |
| **SSRF-Safe Content Interface** | Interface Architecture Defined | Phase 2 |
| **Labelled Evaluation Benchmark** | Initial Synthetic Test Suite | Week 2 |
| **Machine Learning Heuristic Calibration** | Rule-Based Expert Weights | Week 2–3 |
| **Domain Reputation Lookups** | Planned Offline Mock / Safe API | Week 3 |
| **Sandboxed DOM / Visual Evidence** | Planned Containerized Sandbox | Week 3–4 |
| **C++ High-Throughput Tokenizer** | Architectural Design Defined | Future Extension |

---

## 2. Four-Week Step-by-Step Implementation Roadmap

### Week 1: Prototype Stabilization & Feature Refinement
- **Objective:** Consolidate the lexical screener, expand test coverage, and improve edge-case parsing.
- **Key Tasks:**
  1. Add support for obfuscated IP notations (octal IPs e.g. `0300.0250.0001.0001`, dword integer IPs).
  2. Integrate Public Suffix List (PSL) via a lightweight local lookup table for accurate multi-level TLD identification (e.g. `.co.uk`, `.gov.in`, `.ac.za`).
  3. Expand automated unit tests to 40+ test cases covering edge cases in internationalized domains and URL fragments.
  4. Perform security code audit on input validation routines to ensure zero injection vulnerabilities.
- **Deliverables:**
  - Hardened `analyzer/url_features.py` module with PSL support.
  - Test suite with 100% statement coverage on analyzer logic.

---

### Week 2: Labelled Benchmark Dataset & Quantitative Evaluation
- **Objective:** Measure and scientifically calibrate the heuristic scoring engine against real-world data.
- **Key Tasks:**
  1. Construct a balanced benchmark dataset of 2,000 labelled URLs:
     - 1,000 verified malicious URLs from public repositories (e.g., PhishTank, OpenPhish archives).
     - 1,000 benign URLs from the Tranco Top 10k list.
  2. Implement an automated evaluation runner script (`scripts/evaluate_dataset.py`) to calculate:
     - **Accuracy**
     - **Precision** (Positive Predictive Value)
     - **Recall** (Sensitivity / Detection Rate)
     - **False Positive Rate (FPR)**
     - **False Negative Rate (FNR)**
     - **Receiver Operating Characteristic (ROC-AUC)**
  3. Optimize indicator weights in `analyzer/config.py` using logistic regression or decision tree feature importance to minimize FPR on benign corporate domains.
- **Deliverables:**
  - `data/benchmark_dataset.csv` (sample dataset).
  - Quantitative benchmark report comparing unweighted vs. calibrated scoring.

---

### Week 3: Domain Reputation & Safe Sandboxed Content Inspection
- **Objective:** Extend analysis capabilities beyond lexical features using safe, rate-limited external checks.
- **Key Tasks:**
  1. **Safe Domain Reputation Connector:**
     - Implement an opt-in reputation module querying free community endpoints (e.g., DNSBL, Tranco rank check, or optional VirusTotal API key).
     - Cache domain reputation responses in SQLite to prevent duplicate lookups and respect rate limits.
  2. **SSRF-Guarded Content Fetcher:**
     - Implement `analyzer/content_analyzer_interface.py` using `urllib3` with custom IP socket binding.
     - Validate DNS resolution against `SafeNetworkValidator.is_ip_allowed()` *before* socket connection to eliminate DNS rebinding attacks.
     - Enforce maximum 2 redirects, 500 KB response limit, and 3-second timeout.
     - Parse HTML headers and `<title>` / `<form>` tags without executing client scripts.
- **Deliverables:**
  - `analyzer/reputation.py` module.
  - Safe, sandboxed content analyzer implementation with SSRF validation suite.

---

### Week 4: Multimodal Synthesis, Architectural Diagrams & Demonstration Finalization
- **Objective:** Integrate lexical, reputation, and structural signals into an ensemble report and finalize project documentation.
- **Key Tasks:**
  1. **Ensemble Risk Model:**
     - Combine Lexical Risk (50% weight), Reputation Risk (30% weight), and Content Risk (20% weight) into an integrated composite score.
  2. **User Interface Polish:**
     - Add interactive radar charts visualizing risk factor distributions using lightweight SVG/Canvas.
     - Add printable PDF report generator for academic project portfolios.
  3. **Academic Deliverables:**
     - Generate high-resolution architectural system diagrams (Data Flow Diagram, Component Diagram).
     - Prepare presentation slides covering problem definition, methodology, evaluation metrics, and live demo.
- **Deliverables:**
  - Complete project documentation package (`docs/final_report.pdf`).
  - Polished demonstration repository with release tagging.
