"""
ScanLink - URL Normalization & Feature Extraction Engine
Extracts lexical, structural, and syntactical indicators from a submitted URL.
Does not perform active network requests, ensuring zero SSRF risk and local safety.
"""

import ipaddress
import re
import urllib.parse
from typing import Dict, Any, Tuple, Optional
from .config import (
    TARGETED_BRANDS,
    SOCIAL_ENGINEERING_KEYWORDS,
    SUSPICIOUS_EXTENSIONS,
    STANDARD_WEB_PORTS,
)


class URLValidationError(ValueError):
    """Custom exception raised when a URL cannot be validated or parsed."""
    pass


def normalize_url(raw_input: str) -> Tuple[str, urllib.parse.SplitResult]:
    """
    Safely normalizes user input into a canonical URL string and SplitResult object.
    
    Rules:
    - Strips leading/trailing whitespace.
    - Rejects empty or whitespace-only inputs.
    - If no scheme is provided (e.g., 'example.com/login'), prepends 'https://'.
    - Lowercases scheme and hostname.
    - Handles IDN / Punycode decoding safely.
    - Validates hostname existence.
    """
    if not raw_input or not raw_input.strip():
        raise URLValidationError("URL cannot be empty. Please enter a valid website address.")
    
    cleaned = raw_input.strip()
    
    # Normalize accidental single slashes or malformed scheme prefix if present
    if re.match(r"^(https?):/(?!/)", cleaned, re.IGNORECASE):
        cleaned = re.sub(r"^(https?):/(?!/)", r"\1://", cleaned, flags=re.IGNORECASE)

    # Check for scheme: if absent or relative, default strictly to https://
    # This ensures modern transport defaults (e.g., 'www.google.com' -> 'https://www.google.com')
    # and prevents contradictory "Unencrypted Transport (HTTP)" false warnings.
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", cleaned):
        # Could be scheme-relative (//example.com) or bare host (example.com)
        if cleaned.startswith("//"):
            cleaned = "https:" + cleaned
        else:
            cleaned = "https://" + cleaned
            
    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except Exception as exc:
        raise URLValidationError(f"Malformed URL structure: {str(exc)}") from exc

    # Validate scheme
    if parsed.scheme.lower() not in ("http", "https"):
        raise URLValidationError(
            f"Unsupported protocol '{parsed.scheme}'. ScanLink analyzes web URLs (HTTP or HTTPS)."
        )

    # Validate netloc / hostname
    hostname = parsed.hostname
    if not hostname:
        raise URLValidationError(
            "Invalid URL: Missing hostname or domain name (e.g., 'example.com')."
        )

    # Normalize hostname to lowercase and safe ASCII / punycode representation
    try:
        # Encode to IDNA / punycode if unicode characters exist, then back to ascii string
        ascii_hostname = hostname.encode("idna").decode("ascii").lower()
    except Exception:
        # If IDNA encoding fails, fallback to clean lowercase
        ascii_hostname = hostname.lower()

    # Reconstruct normalized URL string
    netloc_parts = []
    if parsed.username or parsed.password:
        userinfo = parsed.username or ""
        if parsed.password:
            userinfo += f":{parsed.password}"
        netloc_parts.append(f"{userinfo}@")
        
    netloc_parts.append(ascii_hostname)
    
    if parsed.port:
        # Include port only if non-standard or explicitly specified
        netloc_parts.append(f":{parsed.port}")
        
    normalized_netloc = "".join(netloc_parts)
    
    normalized_url = urllib.parse.urlunsplit((
        parsed.scheme.lower(),
        normalized_netloc,
        parsed.path or "/",
        parsed.query,
        parsed.fragment
    ))
    
    # Re-split normalized string for feature extraction
    normalized_parsed = urllib.parse.urlsplit(normalized_url)
    return normalized_url, normalized_parsed


def is_ip_address(hostname: str) -> Tuple[bool, Optional[str]]:
    """
    Checks if a hostname is an IPv4 or IPv6 address, including obfuscated
    representations (octal-dotted, mixed hex-dotted, 32-bit dword integers).
    Returns (is_ip, ip_version_or_format).
    """
    if not hostname:
        return False, None
    
    # Remove surrounding brackets if IPv6
    clean_host = hostname.strip("[]")
    
    # 1. Standard IPv4 or IPv6 check
    try:
        ip_obj = ipaddress.ip_address(clean_host)
        return True, f"IPv{ip_obj.version}"
    except ValueError:
        pass

    # 2. Check for 4-part dotted notation with octal or hexadecimal segments
    # e.g., 0300.0250.0001.0001 or 0x7f.0.0.1
    parts = clean_host.split(".")
    if len(parts) == 4:
        octets = []
        has_obfuscation = False
        for p in parts:
            try:
                if p.lower().startswith("0x"):
                    val = int(p, 16)
                    has_obfuscation = True
                elif p.startswith("0") and len(p) > 1 and p.isdigit():
                    val = int(p, 8)
                    has_obfuscation = True
                elif p.isdigit():
                    val = int(p, 10)
                else:
                    break
                if 0 <= val <= 255:
                    octets.append(val)
                else:
                    break
            except ValueError:
                break
        if len(octets) == 4 and has_obfuscation:
            canonical_ip = f"{octets[0]}.{octets[1]}.{octets[2]}.{octets[3]}"
            return True, f"Obfuscated Dotted IPv4 ({canonical_ip})"
        
    # 3. Check for single hexadecimal 32-bit integer IP (e.g., 0x7f000001)
    if re.fullmatch(r"0x[0-9a-fA-F]{1,8}", clean_host, re.IGNORECASE):
        try:
            val = int(clean_host, 16)
            if 0 <= val <= 4294967295:
                return True, f"Hexadecimal IP ({ipaddress.IPv4Address(val)})"
        except (ValueError, OverflowError):
            pass

    # 4. Check for decimal encoded dword 32-bit integer IP (e.g., 2130706433)
    if re.fullmatch(r"\d{7,10}", clean_host):
        try:
            val = int(clean_host, 10)
            if 0 <= val <= 4294967295:
                return True, f"Dword Integer IP ({ipaddress.IPv4Address(val)})"
        except (ValueError, OverflowError):
            pass
        
    return False, None


def get_domain_and_subdomains(hostname: str) -> Tuple[str, list, int]:
    """
    Extracts the root domain, list of subdomains, and subdomain count.
    Handles standard multi-part TLDs (e.g., .co.uk, .com.au, .gov.in, .org.in).
    """
    if not hostname:
        return "", [], 0
        
    parts = hostname.lower().split(".")
    if len(parts) <= 1:
        return hostname, [], 0
        
    # Common two-part effective TLDs (Public Suffix List core ccSLDs)
    two_part_tlds = {
        # United Kingdom
        "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "ltd.uk", "plc.uk", "sch.uk",
        # India
        "co.in", "net.in", "org.in", "gen.in", "firm.in", "ind.in", "nic.in", "ac.in", "edu.in", "res.in", "gov.in",
        # Australia
        "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
        # Japan
        "co.jp", "ne.jp", "ac.jp", "ed.jp", "go.jp", "or.jp", "gr.jp",
        # Brazil
        "com.br", "net.br", "gov.br", "org.br", "edu.br",
        # Singapore
        "com.sg", "edu.sg", "gov.sg", "net.sg", "org.sg",
        # New Zealand
        "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz", "school.nz",
        # South Africa
        "co.za", "org.za", "gov.za", "ac.za", "net.za",
        # Turkey
        "com.tr", "edu.tr", "gov.tr", "org.tr", "net.tr",
        # Canada
        "gc.ca", "qc.ca", "on.ca", "bc.ca", "ab.ca",
        # Other common international ccSLDs
        "com.mx", "org.mx", "edu.mx", "gob.mx",
        "co.kr", "or.kr", "go.kr", "ac.kr",
        "co.il", "org.il", "ac.il", "gov.il",
        "com.tw", "org.tw", "gov.tw", "edu.tw",
        "com.hk", "org.hk", "gov.hk", "edu.hk",
    }
    
    last_two = ".".join(parts[-2:])
    if len(parts) >= 3 and last_two in two_part_tlds:
        # e.g., sub.example.co.uk -> root is example.co.uk
        root_domain = ".".join(parts[-3:])
        subdomain_parts = parts[:-3]
    else:
        # e.g., sub.example.com -> root is example.com
        root_domain = ".".join(parts[-2:])
        subdomain_parts = parts[:-2]
        
    # Remove 'www' if it is the only subdomain (standard benign prefix)
    clean_subdomains = [p for p in subdomain_parts if p]
    return root_domain, clean_subdomains, len(clean_subdomains)


def check_brand_impersonation(hostname: str, root_domain: str) -> Tuple[bool, Optional[str], Optional[str]]:
    """
    Checks if a well-known brand keyword appears in the hostname while the
    registered root domain is NOT an authorized domain for that brand.
    Example: paypal.com.verify-login.tk -> Brand 'paypal', Root 'verify-login.tk' (Spoofed!)
    Example: paypal-support.com -> Brand 'paypal', Root 'paypal-support.com' (Spoofed!)
    Example: www.paypal.com -> Brand 'paypal', Root 'paypal.com' (Legitimate)
    """
    host_lower = hostname.lower()
    
    for brand, legit_domains in TARGETED_BRANDS.items():
        # Check if the brand name is present anywhere in the hostname
        # Match as an isolated token or hyphenated segment, e.g. "paypal" in "paypal-update.com"
        pattern = rf"(^|[.-]){re.escape(brand)}([.-]|$)"
        if re.search(pattern, host_lower) or brand in host_lower:
            # The brand appears in the hostname. Is the root domain legitimate?
            is_legit = any(root_domain == ld or root_domain.endswith("." + ld) for ld in legit_domains)
            if not is_legit:
                return True, brand, legit_domains[0]
                
    return False, None, None


def extract_url_features(raw_url: str) -> Dict[str, Any]:
    """
    Extracts all 13 security-relevant features from a URL without making network requests.
    Returns a dictionary of raw features and metadata.
    """
    normalized_url, parsed = normalize_url(raw_url)
    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""
    
    # 1. Total URL length
    total_length = len(normalized_url)
    
    # 2. Hostname length
    hostname_length = len(hostname)
    
    # 3. Subdomains and root domain
    root_domain, subdomains, subdomain_count = get_domain_and_subdomains(hostname)
    # If subdomains only has 'www', it is standard, so effective count is 0
    effective_subdomain_count = len([s for s in subdomains if s != "www"])
    
    # 4. IP Address host
    is_ip, ip_type = is_ip_address(hostname)
    
    # 5. User-info '@' symbol
    # Check in raw input or parsed username/password/netloc
    has_at_symbol = "@" in parsed.netloc or "@" in raw_url.split("?")[0]
    
    # 6. Hyphens and dots count
    hyphens_in_hostname = hostname.count("-")
    hyphens_in_root = root_domain.count("-")
    dots_in_hostname = hostname.count(".")
    dots_in_path = path.count(".")
    
    # 7. Suspicious URL encoding
    percent_count = normalized_url.count("%")
    has_hex_obfuscation = bool(re.search(r"%[0-9a-fA-F]{2}", normalized_url))
    
    # 8. Punycode or Internationalized Domain Name (IDN)
    has_punycode = "xn--" in hostname.lower()
    has_non_ascii = any(ord(char) > 127 for char in raw_url)
    
    # 9. Port check
    port = parsed.port
    is_non_standard_port = False
    if port is not None and port not in STANDARD_WEB_PORTS:
        is_non_standard_port = True
        
    # 10. HTTPS usage
    is_https = parsed.scheme.lower() == "https"
    
    # 11. Suspicious path and query patterns
    # Check extensions
    path_lower = path.lower()
    has_suspicious_extension = False
    detected_extension = None
    for ext in SUSPICIOUS_EXTENSIONS:
        if path_lower.endswith(ext) or f"{ext}?" in normalized_url.lower():
            has_suspicious_extension = True
            detected_extension = ext
            break
            
    # Check for nested redirection patterns in path or query
    has_nested_redirect = (
        "//" in path[1:] or  # double slash inside path
        bool(re.search(r"(?:url|redirect|next|dest|target|link)=(?:https?%3A%2F%2F|https?://)", query, re.IGNORECASE))
    )
    
    # 12. Misleading brand names
    is_brand_spoofed, spoofed_brand, legit_brand_domain = check_brand_impersonation(hostname, root_domain)
    
    # 13. Social-engineering lure keywords
    combined_path_query = (path + "?" + query).lower()
    detected_keywords = []
    for kw in SOCIAL_ENGINEERING_KEYWORDS:
        # Match as whole word or boundary in path/query
        if re.search(rf"\b{re.escape(kw)}\b", combined_path_query) or f"/{kw}" in combined_path_query or f"={kw}" in combined_path_query:
            detected_keywords.append(kw)
            
    # pyrefly: ignore[invalid-syntax]
    return {
        "raw_url": raw_url,
        "normalized_url": normalized_url,
        "scheme": parsed.scheme.lower(),
        "hostname": hostname,
        "root_domain": root_domain,
        "subdomains": subdomains,
        "effective_subdomain_count": effective_subdomain_count,
        "port": port,
        "path": path,
        "query": query,
        
        # Indicator raw metrics
        "total_length": total_length,
        "hostname_length": hostname_length,
        "is_ip": is_ip,
        "ip_type": ip_type,
        "has_at_symbol": has_at_symbol,
        "hyphens_in_hostname": hyphens_in_hostname,
        "hyphens_in_root": hyphens_in_root,
        "dots_in_hostname": dots_in_hostname,
        "dots_in_path": dots_in_path,
        "percent_count": percent_count,
        "has_hex_obfuscation": has_hex_obfuscation,
        "has_punycode": has_punycode,
        "has_non_ascii": has_non_ascii,
        "is_non_standard_port": is_non_standard_port,
        "is_https": is_https,
        "has_suspicious_extension": has_suspicious_extension,
        "detected_extension": detected_extension,
        "has_nested_redirect": has_nested_redirect,
        "is_brand_spoofed": is_brand_spoofed,
        "spoofed_brand": spoofed_brand,
        "legit_brand_domain": legit_brand_domain,
        "detected_keywords": detected_keywords,
    }
