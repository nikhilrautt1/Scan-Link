"""
PhishGuard - Central Scoring Configuration
Defines heuristic weights, risk thresholds, brand dictionaries, and detection parameters.
All scoring logic references these values so they can be modified and calibrated without
altering the underlying feature extraction engine.
"""

# Maximum and minimum allowable score
MIN_SCORE = 0
MAX_SCORE = 100

# Risk category threshold brackets
# 0-24: Low, 25-49: Medium, 50-74: High, 75-100: Critical
RISK_THRESHOLDS = {
    "Low": (0, 24),
    "Medium": (25, 49),
    "High": (50, 74),
    "Critical": (75, 100),
}

# Indicator weight definitions (Points added when heuristic triggers)
INDICATOR_WEIGHTS = {
    # 1. Total URL length
    "url_length_high": 12,        # > 100 characters
    "url_length_moderate": 7,     # > 75 characters
    
    # 2. Length of the hostname
    "hostname_length_high": 14,   # > 45 characters
    "hostname_length_moderate": 8,# > 30 characters
    
    # 3. Subdomain count
    "excessive_subdomains": 12,   # 3 or more subdomains (e.g., login.paypal.com.attacker.com)
    
    # 4. Direct IP address as host
    "ip_address_host": 22,        # Direct IPv4/IPv6 host instead of domain
    
    # 5. User-info '@' symbol
    "userinfo_at_symbol": 24,     # '@' symbol redirects navigation to authority after '@'
    
    # 6. Unusual hyphens or dots
    "multiple_hyphens_domain": 12,# >= 2 hyphens in registered domain
    "excessive_dots": 8,          # >= 4 dots in total hostname
    
    # 7. Suspicious URL encoding
    "suspicious_encoding": 10,    # Multiple (%-escaped) sequences in path or hostname
    
    # 8. Punycode or IDN homograph
    "punycode_or_idn": 18,        # 'xn--' prefix or non-ASCII characters in hostname
    
    # 9. Uncommon port
    "uncommon_port": 14,          # Non-standard web port (outside 80, 443, 8080, 8443)
    
    # 10. Unencrypted transport (HTTP) / Insecure protocol (cautious interpretation)
    "missing_https": 10,          # Plain HTTP lacks transport encryption
    
    # 11. Suspicious path and query patterns
    "suspicious_file_extension": 16, # Executable/script files (.exe, .scr, .bat, .apk, .vbs)
    "nested_redirection_path": 10,   # Multiple slashes or redirection parameters
    
    # 12. Misleading brand names
    "brand_impersonation": 25,       # Brand name in hostname when registered domain is not legitimate
    
    # 13. Social-engineering keywords
    "social_engineering_keyword": 10,# Phishing lure keywords in path or query
}

# Standard web ports (safe/expected)
STANDARD_WEB_PORTS = {80, 443, 8080, 8443}

# Known high-value target brands and their official canonical domains
# If a brand keyword is found in the hostname but the canonical domain does not match,
# it is flagged as potential brand impersonation.
TARGETED_BRANDS = {
    "paypal": ["paypal.com", "paypal.me"],
    "apple": ["apple.com", "icloud.com"],
    "google": ["google.com", "gmail.com", "googleblog.com"],
    "microsoft": ["microsoft.com", "live.com", "office.com", "outlook.com", "azure.com"],
    "amazon": ["amazon.com", "amazon.co.uk", "amazon.de", "amazon.in", "aws.amazon.com"],
    "netflix": ["netflix.com"],
    "facebook": ["facebook.com", "fb.com", "meta.com"],
    "instagram": ["instagram.com"],
    "bankofamerica": ["bankofamerica.com"],
    "chase": ["chase.com", "jpmorganchase.com"],
    "wellsfargo": ["wellsfargo.com"],
    "binance": ["binance.com"],
    "coinbase": ["coinbase.com"],
    "steam": ["steampowered.com", "steamcommunity.com"],
    "dhl": ["dhl.com"],
    "fedex": ["fedex.com"],
    "dropbox": ["dropbox.com"],
    "yahoo": ["yahoo.com"],
}

# Common social-engineering lure words frequently used in phishing attacks
# Evaluated strictly in context (path/query, or paired with suspicious domain structures)
SOCIAL_ENGINEERING_KEYWORDS = [
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "account",
    "secure",
    "security",
    "update",
    "upgrade",
    "reward",
    "prize",
    "password",
    "credential",
    "banking",
    "confirm",
    "confirmation",
    "wallet",
    "support",
    "billing",
    "authenticate",
    "validate",
    "recover",
    "unusual-activity",
    "kyc",
]

# Suspicious file extensions often associated with drive-by downloads or credential stealers
SUSPICIOUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".apk", ".msi", ".vbs", ".ps1", ".jar", ".iso", ".dmg"
}
