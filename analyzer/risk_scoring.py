"""
PhishGuard - Explainable Heuristic Risk Scoring Engine
Calculates reproducible risk scores (0-100) and compiles structured, transparent
indicator explanations suitable for academic evaluation and live demonstration.
"""

from typing import Dict, Any, List, Tuple
from .config import (
    INDICATOR_WEIGHTS,
    RISK_THRESHOLDS,
    MIN_SCORE,
    MAX_SCORE,
)
from .url_features import extract_url_features, URLValidationError


def get_risk_category(score: int) -> str:
    """Maps a numerical score (0-100) to its standardized risk category."""
    for category, (low, high) in RISK_THRESHOLDS.items():
        if low <= score <= high:
            return category
    if score >= 75:
        return "Critical"
    return "Low"


def evaluate_indicators(features: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], int]:
    """
    Evaluates each of the 13 indicators against extracted features.
    Returns:
    - indicators_list: List of detailed indicator dicts
    - total_calculated_score: Uncapped integer score
    """
    indicators: List[Dict[str, Any]] = []
    total_score = 0

    # 1. Total URL length
    length = features["total_length"]
    if length > 100:
        pts = INDICATOR_WEIGHTS["url_length_high"]
        total_score += pts
        indicators.append({
            "id": "url_length",
            "name": "Total URL Length",
            "status": "detected",
            "contribution": pts,
            "severity": "medium",
            "explanation": (
                f"Elevated URL length ({length} characters). Attackers frequently craft lengthy URLs "
                "to bury malicious domain components, embed tracking tokens, or bypass naive filters."
            )
        })
    elif length > 75:
        pts = INDICATOR_WEIGHTS["url_length_moderate"]
        total_score += pts
        indicators.append({
            "id": "url_length",
            "name": "Total URL Length",
            "status": "detected",
            "contribution": pts,
            "severity": "low",
            "explanation": (
                f"Moderately long URL ({length} characters). While some legitimate deep links are long, "
                "excessive length is commonly observed in phishing lures."
            )
        })
    else:
        indicators.append({
            "id": "url_length",
            "name": "Total URL Length",
            "status": "not_detected",
            "contribution": 0,
            "severity": "none",
            "explanation": f"Normal length ({length} characters). Conforms to typical benign web links."
        })

    # 2. Length of the hostname
    host_len = features["hostname_length"]
    if host_len > 45:
        pts = INDICATOR_WEIGHTS["hostname_length_high"]
        total_score += pts
        indicators.append({
            "id": "hostname_length",
            "name": "Hostname Length",
            "status": "detected",
            "contribution": pts,
            "severity": "medium",
            "explanation": (
                f"Exceptionally long hostname ({host_len} characters). Attackers use long hostnames for "
                "subdomain stacking and automated Domain Generation Algorithms (DGA)."
            )
        })
    elif host_len > 30:
        pts = INDICATOR_WEIGHTS["hostname_length_moderate"]
        total_score += pts
        indicators.append({
            "id": "hostname_length",
            "name": "Hostname Length",
            "status": "detected",
            "contribution": pts,
            "severity": "low",
            "explanation": (
                f"Hostname is moderately long ({host_len} characters). Most legitimate primary domains "
                "are concise for brand recognition."
            )
        })
    else:
        indicators.append({
            "id": "hostname_length",
            "name": "Hostname Length",
            "status": "not_detected",
            "contribution": 0,
            "severity": "none",
            "explanation": f"Concise hostname ({host_len} characters)."
        })

    # 3. Number of subdomains
    sub_count = features["effective_subdomain_count"]
    if sub_count >= 3:
        pts = INDICATOR_WEIGHTS["excessive_subdomains"]
        total_score += pts
        subs_repr = ", ".join(features["subdomains"])
        indicators.append({
            "id": "subdomain_count",
            "name": "Subdomain Hierarchy",
            "status": "detected",
            "contribution": pts,
            "severity": "medium",
            "explanation": (
                f"Deep subdomain nesting detected ({sub_count} subdomains: {subs_repr}). Multi-level "
                "subdomains are commonly used to mimic trusted brand structures before an attacker-controlled root."
            )
        })
    elif sub_count == 2:
        pts = 6
        total_score += pts
        subs_repr = ", ".join(features["subdomains"])
        indicators.append({
            "id": "subdomain_count",
            "name": "Subdomain Hierarchy",
            "status": "detected",
            "contribution": pts,
            "severity": "low",
            "explanation": f"Two subdomains present ({subs_repr}). Slightly complex domain hierarchy."
        })
    else:
        indicators.append({
            "id": "subdomain_count",
            "name": "Subdomain Hierarchy",
            "status": "not_detected",
            "contribution": 0,
            "severity": "none",
            "explanation": f"Standard domain hierarchy ({sub_count} non-www subdomains)."
        })

    # 4. Use of an IP address as host
    if features["is_ip"]:
        pts = INDICATOR_WEIGHTS["ip_address_host"]
        total_score += pts
        indicators.append({
            "id": "ip_address",
            "name": "Direct IP Address Host",
            "status": "detected",
            "contribution": pts,
            "severity": "high",
            "explanation": (
                f"Direct IP host ({features['hostname']} [{features['ip_type']}]) used instead of a domain name. "
                "Legitimate organizations rarely direct public visitors to raw IP addresses, as it bypasses DNS reputation."
            )
        })
    else:
        indicators.append({
            "id": "ip_address",
            "name": "Direct IP Address Host",
            "status": "not_detected",
            "contribution": 0,
            "severity": "none",
            "explanation": "Standard DNS domain name used (no raw IPv4/IPv6 address)."
        })

    # 5. Presence of '@' symbol or user-info
    if features["has_at_symbol"]:
        pts = INDICATOR_WEIGHTS["userinfo_at_symbol"]
        total_score += pts
        indicators.append({
            "id": "userinfo_symbol",
            "name": "User-Info Delimiter (@)",
            "status": "detected",
            "contribution": pts,
            "severity": "high",
            "explanation": (
                "Presence of '@' in the URL authority section. RFC 3986 treats everything preceding '@' as "
                "user credentials, while resolving traffic to the host following '@'. This is a classic phishing spoof technique."
            )
        })
    else:
        indicators.append({
            "id": "userinfo_symbol",
            "name": "User-Info Delimiter (@)",
            "status": "not_detected",
            "contribution": 0,
            "severity": "none",
            "explanation": "No deceptive '@' userinfo credentials syntax present."
        })

    # 6. Unusual numbers of hyphens or dots
    hyphen_pts = 0
    hyphen_reasons = []
    if features["hyphens_in_root"] >= 2:
        hyphen_pts = INDICATOR_WEIGHTS["multiple_hyphens_domain"]
        hyphen_reasons.append(f"{features['hyphens_in_root']} hyphens in registered domain")
    elif features["hyphens_in_hostname"] >= 2:
        hyphen_pts = 8
        hyphen_reasons.append(f"{features['hyphens_in_hostname']} hyphens across hostname")
        
    if features["dots_in_hostname"] >= 4:
        hyphen_pts = max(hyphen_pts, INDICATOR_WEIGHTS["excessive_dots"])
        hyphen_reasons.append(f"{features['dots_in_hostname']} dots in hostname")

    if hyphen_pts > 0:
        total_score += hyphen_pts
        indicators.append({
            "id": "hyphens_dots",
            "name": "Hyphen & Dot Frequency",
            "status": "detected",
            "contribution": hyphen_pts,
            "severity": "medium",
            "explanation": (
                f"Abnormal punctuation detected: {', '.join(hyphen_reasons)}. Phishers concatenate keywords "
                "with hyphens (e.g. 'paypal-account-security.com') to create convincing fake brands."
            )
        })
    else:
        indicators.append({
            "id": "hyphens_dots",
            "name": "Hyphen & Dot Frequency",
            "status": "not_detected",
            "contribution": 0,
            "severity": "none",
            "explanation": "Normal punctuation usage in domain and path structure."
        })

    # 7. Suspicious URL encoding
    if features["percent_count"] >= 3 or features["has_hex_obfuscation"]:
        pts = INDICATOR_WEIGHTS["suspicious_encoding"]
        total_score += pts
        indicators.append({
            "id": "url_encoding",
            "name": "URL Percent-Encoding",
            "status": "detected",
            "contribution": pts,
            "severity": "medium",
            "explanation": (
                f"Found {features['percent_count']} percent-encoded sequences (%XX). Multiple hex escapes "
                "are frequently employed to obscure target paths and evade signature-based security scanners."
            )
        })
    elif features["percent_count"] > 0:
        pts = 4
        total_score += pts
        indicators.append({
            "id": "url_encoding",
            "name": "URL Percent-Encoding",
            "status": "detected",
            "contribution": pts,
            "severity": "low",
            "explanation": f"Minor percent-encoding observed ({features['percent_count']} sequence). Standard for special query parameters."
        })
    else:
        indicators.append({
            "id": "url_encoding",
            "name": "URL Percent-Encoding",
            "status": "not_detected",
            "contribution": 0,
            "severity": "none",
            "explanation": "Clean ASCII character representation; no obfuscated hex escapes detected."
        })

    # 8. Punycode or Internationalized Domain Name (IDN)
    if features["has_punycode"] or features["has_non_ascii"]:
        pts = INDICATOR_WEIGHTS["punycode_or_idn"]
        total_score += pts
        indicators.append({
            "id": "punycode_idn",
            "name": "Punycode & IDN Homographs",
            "status": "detected",
            "contribution": pts,
            "severity": "high",
            "explanation": (
                "Punycode ('xn--') or non-ASCII characters detected in the domain. Homograph attacks exploit "
                "visually identical glyphs across different alphabets (e.g., Cyrillic 'а' replacing Latin 'a') to mimic trusted domains."
            )
        })
    else:
        indicators.append({
            "id": "punycode_idn",
            "name": "Punycode & IDN Homographs",
            "status": "not_detected",
            "contribution": 0,
            "severity": "none",
            "explanation": "Standard Latin ASCII charset. No punycode prefix ('xn--') or homograph characters detected."
        })

    # 9. Uncommon Port
    if features["is_non_standard_port"]:
        pts = INDICATOR_WEIGHTS["uncommon_port"]
        total_score += pts
        indicators.append({
            "id": "uncommon_port",
            "name": "Non-Standard Web Port",
            "status": "detected",
            "contribution": pts,
            "severity": "medium",
            "explanation": (
                f"Non-standard port (:{features['port']}) specified in the URL. Benign public websites standardly "
                "bind to 80 (HTTP) or 443 (HTTPS). Non-standard ports often run provisional proxies or command servers."
            )
        })
    else:
        port_desc = f":{features['port']}" if features['port'] else "default 80/443"
        indicators.append({
            "id": "uncommon_port",
            "name": "Non-Standard Web Port",
            "status": "not_detected",
            "contribution": 0,
            "severity": "none",
            "explanation": f"Operating on standard web port ({port_desc})."
        })

    # 10. Unencrypted Transport / Insecure HTTP (Interpreted cautiously)
    if not features["is_https"]:
        pts = INDICATOR_WEIGHTS["missing_https"]
        total_score += pts
        indicators.append({
            "id": "https_usage",
            "name": "Unencrypted Transport (HTTP)",
            "status": "detected",
            "contribution": pts,
            "severity": "medium",
            "explanation": (
                "Unencrypted cleartext transport detected (HTTP). The connection lacks SSL/TLS encryption, "
                "exposing credentials, session tokens, and data to interception in transit. "
                "Legitimate portals handling credentials or payments universally enforce HTTPS."
            )
        })
    else:
        indicators.append({
            "id": "https_usage",
            "name": "Unencrypted Transport (HTTP)",
            "status": "not_detected",
            "contribution": 0,
            "severity": "none",
            "explanation": (
                "Encrypted HTTPS transport is present; unencrypted cleartext HTTP was not detected. "
                "(Note: HTTPS alone does not prove the website is safe; modern phishing kits widely "
                "obtain automated free SSL certificates)."
            )
        })

    # 11. Suspicious Path or Query Patterns
    if features["has_suspicious_extension"]:
        pts = INDICATOR_WEIGHTS["suspicious_file_extension"]
        total_score += pts
        indicators.append({
            "id": "suspicious_path",
            "name": "Suspicious Path & Query Patterns",
            "status": "detected",
            "contribution": pts,
            "severity": "high",
            "explanation": (
                f"Executable or dangerous download extension detected in path ('{features['detected_extension']}'). "
                "Phishing attacks frequently package credential stealers or droppers directly in malicious URLs."
            )
        })
    elif features["has_nested_redirect"]:
        pts = INDICATOR_WEIGHTS["nested_redirection_path"]
        total_score += pts
        indicators.append({
            "id": "suspicious_path",
            "name": "Suspicious Path & Query Patterns",
            "status": "detected",
            "contribution": pts,
            "severity": "medium",
            "explanation": (
                "Nested redirection or double-slash pattern detected. Open redirect exploits are used to bounce "
                "users from trusted redirectors to unvetted attacker destinations."
            )
        })
    else:
        indicators.append({
            "id": "suspicious_path",
            "name": "Suspicious Path & Query Patterns",
            "status": "not_detected",
            "contribution": 0,
            "severity": "none",
            "explanation": "No suspicious executable file types or nested redirection parameters found."
        })

    # 12. Misleading Brand Names
    if features["is_brand_spoofed"]:
        pts = INDICATOR_WEIGHTS["brand_impersonation"]
        total_score += pts
        indicators.append({
            "id": "brand_impersonation",
            "name": "Targeted Brand Impersonation",
            "status": "detected",
            "contribution": pts,
            "severity": "high",
            "explanation": (
                f"Targeted brand '{features['spoofed_brand']}' appears in the hostname, but the registered apex "
                f"domain ('{features['root_domain']}') does not match the official brand domain ('{features['legit_brand_domain']}'). "
                "This is a prominent indicator of deceptive brand spoofing."
            )
        })
    else:
        indicators.append({
            "id": "brand_impersonation",
            "name": "Targeted Brand Impersonation",
            "status": "not_detected",
            "contribution": 0,
            "severity": "none",
            "explanation": "No high-value brand spoofing patterns detected in the hostname hierarchy."
        })

    # 13. Social-Engineering Keywords
    kws = features["detected_keywords"]
    if kws:
        pts = INDICATOR_WEIGHTS["social_engineering_keyword"]
        total_score += pts
        kws_str = ", ".join(f"'{k}'" for k in kws[:4])
        indicators.append({
            "id": "social_engineering",
            "name": "Social-Engineering Keywords",
            "status": "detected",
            "contribution": pts,
            "severity": "medium",
            "explanation": (
                f"Detected credential/urgency keywords ({kws_str}) in path or query. In conjunction with suspicious "
                "domain patterns, these keywords signal phishing lures designed to prompt credential submission."
            )
        })
    else:
        indicators.append({
            "id": "social_engineering",
            "name": "Social-Engineering Keywords",
            "status": "not_detected",
            "contribution": 0,
            "severity": "none",
            "explanation": "No common social-engineering credential or urgency keywords found."
        })

    return indicators, total_score


def generate_summary(
    risk_category: str,
    score: int,
    detected_indicators: List[Dict[str, Any]],
    features: Dict[str, Any]
) -> str:
    """Generates an explainable, plain-English summary of the scan assessment."""
    detected_names = [ind["name"] for ind in detected_indicators if ind["status"] == "detected"]
    count = len(detected_names)

    if risk_category == "Critical":
        return (
            f"CRITICAL RISK ({score}/100): This URL demonstrates multiple high-confidence indicators of malicious phishing "
            f"({', '.join(detected_names[:3])}). Extreme caution is advised; do not enter credentials or download files from this location."
        )
    elif risk_category == "High":
        return (
            f"HIGH RISK ({score}/100): The URL triggers significant suspicious characteristics ({', '.join(detected_names[:3])}). "
            "The structural features suggest deliberate obfuscation or deceptive brand mimicry."
        )
    elif risk_category == "Medium":
        return (
            f"MEDIUM RISK ({score}/100): The URL contains moderate anomalies ({', '.join(detected_names) if detected_names else 'heuristic signals'}). "
            "While it may be an unusual marketing or tracking link, caution should be exercised before interacting with sensitive portals."
        )
    else:
        return (
            f"LOW RISK ({score}/100): No prominent phishing indicators were observed across the 13 evaluated lexical heuristics. "
            "The URL conforms to standard conventions for domain name, structure, and transport."
        )


def analyze_url(raw_url: str) -> Dict[str, Any]:
    """
    Main entry point for URL analysis.
    Takes a raw URL string, extracts features, calculates reproducible score,
    and returns a comprehensive explainable report.
    """
    features = extract_url_features(raw_url)
    indicators, raw_score = evaluate_indicators(features)
    
    # Clamp score between MIN_SCORE and MAX_SCORE
    final_score = max(MIN_SCORE, min(MAX_SCORE, raw_score))
    category = get_risk_category(final_score)
    
    detected_list = [ind for ind in indicators if ind["status"] == "detected"]
    summary_text = generate_summary(category, final_score, detected_list, features)
    
    # Specification of checks performed vs not performed
    scope_notes = {
        "checks_performed": [
            "URL lexical length & structure analysis",
            "Hostname & apex domain decomposition",
            "Subdomain tier calculation",
            "IPv4 / IPv6 literal detection",
            "RFC 3986 user-info (@) delimiter inspection",
            "Hyphen and dot frequency anomalies",
            "Percent-encoding and hex obfuscation checks",
            "Punycode (xn--) and IDN homograph detection",
            "Non-standard TCP port scanning",
            "Unencrypted transport (HTTP) presence evaluation",
            "Path executable extensions & redirect patterns",
            "High-value brand impersonation cross-matching",
            "Social-engineering keyword contextual detection"
        ],
        "checks_not_performed": [
            "Active website content & HTML fetching (Disabled to guarantee zero SSRF exposure)",
            "Dynamic JavaScript execution / sandbox rendering",
            "Live SSL/TLS X.509 certificate chain validation",
            "Commercial third-party threat intelligence API lookups"
        ]
    }
    
    return {
        "submitted_url": raw_url,
        "normalized_url": features["normalized_url"],
        "hostname": features["hostname"],
        "root_domain": features["root_domain"],
        "risk_score": final_score,
        "risk_category": category,
        "summary": summary_text,
        "indicators": indicators,
        "detected_count": len(detected_list),
        "total_indicators_checked": len(indicators),
        "scope_notes": scope_notes,
        "features": features,
    }


def calculate_risk_score(raw_url: str) -> int:
    """Convenience helper returning just the integer risk score."""
    result = analyze_url(raw_url)
    return result["risk_score"]
