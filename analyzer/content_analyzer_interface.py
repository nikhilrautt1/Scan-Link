"""
PhishGuard - Content Analyzer Interface & SSRF-Safe Architecture
Defines the abstract interface and security specifications for future website content analysis.
In this prototype, active network fetching is intentionally disabled to safeguard against
Server-Side Request Forgery (SSRF) and malicious payload downloads.
"""

from abc import ABC, abstractmethod
from typing import Dict, Any, Optional
import ipaddress


class SafeNetworkValidator:
    """
    Security validator for future dynamic network requests.
    Prevents SSRF attacks by blocking private, loopback, link-local, and cloud metadata IPs.
    """
    BLOCKED_NETWORKS = [
        ipaddress.ip_network("0.0.0.0/8"),          # Current network
        ipaddress.ip_network("10.0.0.0/8"),         # Private RFC 1918
        ipaddress.ip_network("100.64.0.0/10"),      # Carrier-grade NAT
        ipaddress.ip_network("127.0.0.0/8"),        # Loopback
        ipaddress.ip_network("169.254.0.0/16"),     # Link-local / AWS & Cloud Metadata (169.254.169.254)
        ipaddress.ip_network("172.16.0.0/12"),      # Private RFC 1918
        ipaddress.ip_network("192.0.0.0/24"),       # IETF Protocol Assignments
        ipaddress.ip_network("192.0.2.0/24"),       # TEST-NET-1
        ipaddress.ip_network("192.168.0.0/16"),     # Private RFC 1918
        ipaddress.ip_network("198.18.0.0/15"),      # Network benchmark tests
        ipaddress.ip_network("198.51.100.0/24"),    # TEST-NET-2
        ipaddress.ip_network("203.0.113.0/24"),     # TEST-NET-3
        ipaddress.ip_network("224.0.0.0/4"),        # Multicast
        ipaddress.ip_network("240.0.0.0/4"),        # Reserved
        ipaddress.ip_network("::1/128"),            # IPv6 loopback
        ipaddress.ip_network("fc00::/7"),           # IPv6 Unique local
        ipaddress.ip_network("fe80::/10"),          # IPv6 Link-local
    ]

    @classmethod
    def is_ip_allowed(cls, ip_str: str) -> bool:
        """
        Validates if an resolved IP address belongs to the public Internet.
        Returns False if the IP points to internal, private, loopback, or metadata addresses.
        """
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            for network in cls.BLOCKED_NETWORKS:
                if ip_obj in network:
                    return False
            return True
        except ValueError:
            return False


class ContentAnalyzerInterface(ABC):
    """
    Modular abstraction for Phase 2 website content and DOM analysis.
    Future implementations must implement safe sandboxed fetching complying with:
    - DNS resolution pre-validation (SafeNetworkValidator)
    - Strict redirect hop count (max 3 redirects, re-validating each destination IP)
    - Response size cap (e.g., max 1 MB)
    - Request timeout (max 3 seconds)
    - No script execution on the host machine (isolated headless browser or raw HTML parser)
    """

    @abstractmethod
    def fetch_and_analyze(self, normalized_url: str) -> Dict[str, Any]:
        """
        Executes sandboxed content inspection.
        Returns a dictionary containing:
        - page_title: str
        - forms_detected: List[Dict] (e.g. password fields)
        - brand_logos_claimed: List[str]
        - content_risk_delta: int (-10 to +30)
        - analysis_notes: str
        """
        pass

    @abstractmethod
    def is_enabled(self) -> bool:
        """Indicates whether content analysis is active and configured."""
        pass


class StubContentAnalyzer(ContentAnalyzerInterface):
    """
    Default safe implementation used in the prototype.
    Declares content fetching as intentionally disabled for student environment safety.
    """

    def fetch_and_analyze(self, normalized_url: str) -> Dict[str, Any]:
        return {
            "status": "not_performed",
            "reason": (
                "Content fetching intentionally disabled in prototype to ensure zero SSRF exposure "
                "and host sandbox safety. Ready for Phase 2 extension."
            ),
            "content_risk_delta": 0,
            "page_title": None,
            "forms_detected": [],
        }

    def is_enabled(self) -> bool:
        return False
