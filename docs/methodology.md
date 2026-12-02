# PhishGuard — Analysis Methodology & Technical Architecture

## 1. Executive Summary

**PhishGuard** is a transparent, explainable, rule-based URL screening and risk analysis system engineered as an academic mini-project prototype. The system operates on the principle that the vast majority of phishing campaigns utilize discernible structural, lexical, and syntactical anomalies in their Uniform Resource Locators (URLs) to deceive human targets and bypass automated email gateways.

Rather than relying on opaque "black box" machine learning models or fetching untrusted remote resources, PhishGuard performs deterministic, zero-network-risk feature extraction. Every evaluation produces a reproducible risk score between 0 and 100, categorized into four standardized risk tiers: **Low (0–24)**, **Medium (25–49)**, **High (50–74)**, and **Critical (75–100)**.

---

## 2. Theoretical Foundation & Research Inspiration

PhishGuard draws inspiration from contemporary academic literature in automated phishing detection, notably:

> **ChatPhishDetector: Detecting Phishing Sites Using Large Language Models**  
> *Takashi Koide, Hiroki Nakano, and Daiki Chiba (2023)*

### How PhishGuard Adapts Research Principles:
1. **Explainable Risk Scoring:** In contrast to binary classification ("Phishing" vs. "Legitimate") which provides zero insight to users or analysts, modern research emphasizes explainable evidence decomposition. PhishGuard presents an itemized indicator breakdown with positive and negative weights.
2. **Clear Separation of Evidence:** ChatPhishDetector observed that relying strictly on single modalities (e.g. only HTML or only SSL) leads to systematic evasion. PhishGuard strictly bounds its current evidence to observable lexical features, clearly disclosing what has and has not been verified.
3. **Foundation for Multimodal Pipeline:** PhishGuard establishes Phase 1 (URL Lexical Screener) as a high-speed, pre-filtering tier intended to precede heavier LLM or headless-browser evaluations in subsequent development.

---

## 3. URL Lexical Indicators (The 13 Detection Heuristics)

The core scoring engine analyzes 13 distinct indicators. All indicator weights and thresholds are centralized in [`analyzer/config.py`](file:///c:/Users/Nikhil/OneDrive/Desktop/mini/analyzer/config.py).

### Indicator 1: Total URL Length
- **Rationale:** Benign URLs are typically succinct for human memorability. Attackers intentionally inflate URL length to push suspicious domain names out of mobile address bars, embed base64 tokens, or chain referral parameters.
- **Rules:**
  - Length > 100 chars: **+12 points** (Detected - High)
  - Length > 75 chars: **+7 points** (Detected - Moderate)
  - Length <= 75 chars: **0 points** (Not Detected)

### Indicator 2: Hostname Length
- **Rationale:** Excessively long hostnames (> 30 characters) are heavily correlated with automated Domain Generation Algorithms (DGAs) and multi-tiered subdomain stacking designed to mimic enterprise infrastructure.
- **Rules:**
  - Hostname > 45 chars: **+14 points**
  - Hostname > 30 chars: **+8 points**
  - Hostname <= 30 chars: **0 points**

### Indicator 3: Subdomain Hierarchy Depth
- **Rationale:** Phishing kits frequently operate on subdomains of compromised or free wildcard DNS providers (e.g., `login.paypal.com.customer-security-portal.tk`). Standard websites rarely exceed 1 or 2 subdomains beyond the apex domain.
- **Rules:**
  - Effective subdomains >= 3: **+12 points**
  - Effective subdomains == 2: **+6 points**
  - Standard hierarchy (< 2): **0 points**

### Indicator 4: Direct IP Address as Host
- **Rationale:** The use of raw IPv4 (e.g. `192.168.1.100`), IPv6 (`[2001:db8::1]`), or hexadecimal/decimal-encoded IP addresses in place of a registered domain name allows threat actors to evade domain registration scrutiny and DNS reputation filters.
- **Rules:**
  - Hostname is raw IP: **+22 points** (High Confidence Indicator)
  - Standard registered domain: **0 points**

### Indicator 5: User-Information Credentials Delimiter (`@`)
- **Rationale:** Under RFC 3986 (Section 3.2.1), the `@` character precedes the host authority. Web browsers treat text prior to `@` as optional user credentials and resolve DNS exclusively against the host *after* `@`. Phishers exploit this syntax (e.g. `https://trusted-bank.com@evil-site.net/login`).
- **Rules:**
  - Presence of `@` in authority: **+24 points** (High Confidence Indicator)
  - Absent: **0 points**

### Indicator 6: Hyphen and Dot Frequency Anomalies
- **Rationale:** Attackers use hyphens to concatenate brand keywords into available domains (e.g., `paypal-security-update-center.com`). Consecutive dots in hostname or path are similarly employed to emulate authentic hierarchical structures.
- **Rules:**
  - >= 2 hyphens in registered apex domain: **+12 points**
  - >= 2 hyphens in hostname or >= 4 dots in hostname: **+8 points**
  - Normal punctuation: **0 points**

### Indicator 7: Suspicious URL Percent-Encoding
- **Rationale:** RFC 3986 defines percent-encoding (`%XX`) for reserved characters. Phishers frequently over-encode standard ASCII alphanumeric characters to bypass regex-based security filters and intrusion detection signatures.
- **Rules:**
  - Percent count >= 3 or hex obfuscation: **+10 points**
  - Minor percent-encoding (1-2): **+4 points**
  - Clean representation: **0 points**

### Indicator 8: Punycode & IDN Homograph Attacks
- **Rationale:** Internationalized Domain Names (IDNs) permit Unicode glyphs. Homograph attacks replace Latin letters with visually indistinguishable Cyrillic or Greek characters (e.g., Cyrillic 'а' `U+0430` replacing Latin 'a' `U+0061`). In DNS, these are encoded as Punycode starting with `xn--`.
- **Rules:**
  - Hostname contains `xn--` or non-ASCII characters: **+18 points**
  - Standard Latin ASCII: **0 points**

### Indicator 9: Uncommon Web Port Usage
- **Rationale:** Benign public web applications standardly bind to port 80 (HTTP) or 443 (HTTPS), with common dev/proxy ports being 8080 or 8443. Uncommon ports (e.g. 21, 22, 8000, 8888, 3389, 4444) typically host provisional malicious relays or C2 drop points.
- **Rules:**
  - Non-standard port specified: **+14 points**
  - Standard ports (80/443/8080/8443) or omitted: **0 points**

### Indicator 10: HTTPS Protocol Evaluation (Cautious Interpretation)
- **Rationale:** Cleartext HTTP exposes sensitive credentials to interception. However, **HTTPS presence does not imply safety**; over 80% of active phishing sites leverage automated free TLS certificates (Let's Encrypt, Cloudflare). PhishGuard penalizes cleartext HTTP without blindly trusting HTTPS.
- **Rules:**
  - Plain HTTP protocol: **+10 points**
  - HTTPS protocol: **0 points** (with educational caveat in report)

### Indicator 11: Suspicious Path and Query Patterns
- **Rationale:** Phishing payloads frequently direct victims to download executable binaries (`.exe`, `.scr`, `.bat`, `.apk`) or abuse open redirect parameters (`?redirect=http...`, `//`) to bounce victims to secondary landing pages.
- **Rules:**
  - Executable/dangerous extension detected: **+16 points**
  - Nested redirection parameter / double-slash: **+10 points**
  - Clean path structure: **0 points**

### Indicator 12: Targeted Brand Impersonation
- **Rationale:** PhishGuard maintains a dictionary of high-value brands (PayPal, Apple, Google, Microsoft, Amazon, Netflix, Chase, Binance, etc.) and their official canonical apex domains. If a brand name appears anywhere in the hostname (as subdomain or hyphenated token) while the root apex domain does not match, brand spoofing is detected.
- **Rules:**
  - Brand keyword in hostname with unverified root apex: **+25 points**
  - Authentic brand domain or no brand match: **0 points**

### Indicator 13: Social-Engineering Contextual Keywords
- **Rationale:** Phishing attacks rely on urgent psychological lures (words like `login`, `verify`, `account`, `password`, `update`, `security`, `reward`, `billing`). In conjunction with suspicious URL structures, these keywords are strong contextual signals.
- **Rules:**
  - Lure keywords detected in path or query: **+10 points**
  - No keywords observed: **0 points**

---

## 4. Scoring Algorithm & Reproducibility

The final risk score $S$ is computed as the bounded sum of triggered indicator points $P_i$:

$$S = \max\left(0, \min\left(100, \sum_{i=1}^{13} P_i\right)\right)$$

### Properties:
1. **Determinism:** Given the same input URL and identical configuration weights, $S$ is strictly reproducible.
2. **Bounds:** Score is guaranteed to fall in $[0, 100]$.
3. **No Double-Counting:** Correlated features (e.g. multiple hyphens in root domain vs. total hyphens in hostname) use exclusive priority logic to prevent unfair score compounding.

---

## 5. Security & SSRF Protection Architecture

### Zero Active Network Requests in Prototype
PhishGuard does not issue HTTP requests to submitted URLs from the server backend. This architectural decision guarantees:
- **Zero Server-Side Request Forgery (SSRF):** Attacker cannot submit `http://169.254.169.254/latest/meta-data` or `http://localhost:5000` to probe local network services.
- **Zero Drive-By Downloads:** Server does not execute scripts, load malicious iframes, or download malware payloads.
- **Safe Local Demonstration:** Students can test suspicious links on local laptops without triggering university firewall blocks or infection.

### Future Safe Content Analysis Specification
[`analyzer/content_analyzer_interface.py`](file:///c:/Users/Nikhil/OneDrive/Desktop/mini/analyzer/content_analyzer_interface.py) defines the `SafeNetworkValidator` class. When Phase 2 content analysis is enabled, it enforces:
1. **Pre-flight DNS IP Validation:** Blocks loopback (`127.0.0.0/8`), RFC 1918 private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), and AWS metadata (`169.254.0.0/16`).
2. **Redirect Limits:** Follow at most 3 HTTP redirects, validating destination IPs at each hop.
3. **Strict Resource Caps:** 1 MB payload size limit, 3-second network timeout.
4. **Isolated Sandboxing:** HTML parsing via headless sandboxed containers, never executing untrusted JavaScript in the application runtime.
