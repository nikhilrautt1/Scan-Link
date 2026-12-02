"""
Unit Tests for PhishGuard Analyzer Engine
Validates URL normalization, lexical feature extraction, and heuristic scoring.
"""

import unittest
from analyzer.url_features import normalize_url, extract_url_features, URLValidationError
from analyzer.risk_scoring import analyze_url, calculate_risk_score, get_risk_category


class TestURLAnalyzer(unittest.TestCase):
    """Tests covering all 13 URL indicators and edge conditions."""

    def test_normal_https_url(self):
        """A clean, standard HTTPS URL should receive a Low risk score."""
        url = "https://www.example.com/about"
        result = analyze_url(url)
        self.assertEqual(result["risk_category"], "Low")
        self.assertLessEqual(result["risk_score"], 24)
        self.assertEqual(result["hostname"], "www.example.com")
        self.assertEqual(result["total_indicators_checked"], 13)

    def test_suspicious_ip_address_url(self):
        """A URL with a direct IPv4 host should flag IP address indicator (+22 pts)."""
        url = "http://192.168.1.100/admin/panel"
        result = analyze_url(url)
        ip_ind = next(i for i in result["indicators"] if i["id"] == "ip_address")
        self.assertEqual(ip_ind["status"], "detected")
        self.assertGreaterEqual(result["risk_score"], 25)

    def test_userinfo_at_symbol_url(self):
        """A URL containing '@' user-info syntax should flag deception indicator (+24 pts)."""
        url = "https://legit-bank.com@evil-attacker.net/login"
        result = analyze_url(url)
        at_ind = next(i for i in result["indicators"] if i["id"] == "userinfo_symbol")
        self.assertEqual(at_ind["status"], "detected")
        self.assertEqual(result["hostname"], "evil-attacker.net")
        self.assertGreaterEqual(result["risk_score"], 24)

    def test_many_subdomains(self):
        """A hostname with deep nested subdomains should trigger excessive subdomains indicator."""
        url = "https://login.verify.account.secure.example.org/portal"
        result = analyze_url(url)
        sub_ind = next(i for i in result["indicators"] if i["id"] == "subdomain_count")
        self.assertEqual(sub_ind["status"], "detected")
        self.assertGreaterEqual(result["features"]["effective_subdomain_count"], 3)

    def test_suspicious_path_keywords(self):
        """Social-engineering keywords like login, verify, password in path should trigger."""
        url = "https://example.com/account/verify/login?action=update-password"
        result = analyze_url(url)
        kw_ind = next(i for i in result["indicators"] if i["id"] == "social_engineering")
        self.assertEqual(kw_ind["status"], "detected")
        self.assertIn("verify", result["features"]["detected_keywords"])

    def test_empty_input(self):
        """Empty or whitespace-only inputs must raise URLValidationError."""
        with self.assertRaises(URLValidationError):
            normalize_url("")
        with self.assertRaises(URLValidationError):
            normalize_url("   ")

    def test_malformed_url(self):
        """Malformed protocol or missing host inputs must be rejected safely."""
        with self.assertRaises(URLValidationError):
            normalize_url("ftp://unsupported-scheme.com")
        with self.assertRaises(URLValidationError):
            normalize_url("http://")

    def test_encoded_characters_url(self):
        """Excessive percent-encoding (%XX) should trigger the URL encoding indicator."""
        url = "https://example.com/%70%61%79%70%61%6c/%6c%6f%67%69%6e"
        result = analyze_url(url)
        enc_ind = next(i for i in result["indicators"] if i["id"] == "url_encoding")
        self.assertEqual(enc_ind["status"], "detected")
        self.assertGreaterEqual(result["features"]["percent_count"], 3)

    def test_punycode_internationalized_domain(self):
        """Punycode 'xn--' prefix should be detected as IDN homograph indicator."""
        url = "https://xn--pple-43d.com/support"
        result = analyze_url(url)
        puny_ind = next(i for i in result["indicators"] if i["id"] == "punycode_idn")
        self.assertEqual(puny_ind["status"], "detected")
        self.assertTrue(result["features"]["has_punycode"])

    def test_brand_impersonation(self):
        """Brand name in hostname under an untrusted apex domain should trigger brand spoofing."""
        url = "http://paypal.com.account-verification-notice.tk/signin"
        result = analyze_url(url)
        brand_ind = next(i for i in result["indicators"] if i["id"] == "brand_impersonation")
        self.assertEqual(brand_ind["status"], "detected")
        self.assertEqual(result["features"]["spoofed_brand"], "paypal")
        self.assertIn(result["risk_category"], ["High", "Critical"])

    def test_uncommon_port(self):
        """Non-standard port like :8888 should trigger uncommon port indicator."""
        url = "http://example.com:8888/login"
        result = analyze_url(url)
        port_ind = next(i for i in result["indicators"] if i["id"] == "uncommon_port")
        self.assertEqual(port_ind["status"], "detected")
        self.assertEqual(result["features"]["port"], 8888)

    def test_suspicious_file_extension(self):
        """Executable download extension like .exe or .scr should trigger suspicious path indicator."""
        url = "https://example.com/downloads/security-patch.exe"
        result = analyze_url(url)
        path_ind = next(i for i in result["indicators"] if i["id"] == "suspicious_path")
        self.assertEqual(path_ind["status"], "detected")

    def test_reproducibility(self):
        """The scoring engine must produce identical scores for the same URL."""
        test_url = "http://paypal-security-alert.net/confirm-account.php"
        res1 = analyze_url(test_url)
        res2 = analyze_url(test_url)
        self.assertEqual(res1["risk_score"], res2["risk_score"])
        self.assertEqual(res1["risk_category"], res2["risk_category"])
        self.assertEqual(len(res1["indicators"]), len(res2["indicators"]))

    def test_bare_url_scheme_defaults_to_https(self):
        """Submitting a URL without explicit protocol scheme must default to https://."""
        norm_url, parsed = normalize_url("www.google.com")
        self.assertTrue(norm_url.startswith("https://"))
        self.assertEqual(parsed.scheme, "https")

        # Also verify analyze_url on bare URL defaults to https and does not flag insecure HTTP
        res = analyze_url("www.google.com")
        self.assertEqual(res["normalized_url"], "https://www.google.com/")
        http_ind = next(i for i in res["indicators"] if i["id"] == "https_usage")
        self.assertEqual(http_ind["status"], "not_detected")
        self.assertEqual(http_ind["name"], "Unencrypted Transport (HTTP)")

    def test_unencrypted_transport_indicator_labeling(self):
        """Verify that plain HTTP URLs trigger 'Unencrypted Transport (HTTP)' as detected."""
        res_http = analyze_url("http://example.com")
        http_ind = next(i for i in res_http["indicators"] if i["id"] == "https_usage")
        self.assertEqual(http_ind["name"], "Unencrypted Transport (HTTP)")
        self.assertEqual(http_ind["status"], "detected")
        self.assertEqual(http_ind["contribution"], 10)
        self.assertIn("Unencrypted cleartext transport detected", http_ind["explanation"])

        # And HTTPS URL has status 'not_detected'
        res_https = analyze_url("https://example.com")
        https_ind = next(i for i in res_https["indicators"] if i["id"] == "https_usage")
        self.assertEqual(https_ind["name"], "Unencrypted Transport (HTTP)")
        self.assertEqual(https_ind["status"], "not_detected")
        self.assertEqual(https_ind["contribution"], 0)

    def test_obfuscated_octal_ip(self):
        """Octal-dotted IPv4 addresses (e.g. 0300.0250.0001.0001) should be flagged as IP addresses."""
        res = analyze_url("http://0300.0250.0001.0001/verify")
        ip_ind = next(i for i in res["indicators"] if i["id"] == "ip_address")
        self.assertEqual(ip_ind["status"], "detected")
        self.assertTrue(res["features"]["is_ip"])
        self.assertIn("Obfuscated Dotted IPv4", res["features"]["ip_type"])

    def test_dword_integer_ip(self):
        """Decimal dword integer IPv4 addresses (e.g. 2130706433 for 127.0.0.1) should be flagged."""
        res = analyze_url("http://2130706433/path")
        ip_ind = next(i for i in res["indicators"] if i["id"] == "ip_address")
        self.assertEqual(ip_ind["status"], "detected")
        self.assertTrue(res["features"]["is_ip"])
        self.assertIn("Dword Integer IP", res["features"]["ip_type"])

    def test_mixed_hex_dotted_ip(self):
        """Mixed hex-dotted IPv4 addresses (e.g. 0x7f.0.0.1) should be detected as obfuscated IPs."""
        res = analyze_url("http://0x7f.0.0.1/admin")
        ip_ind = next(i for i in res["indicators"] if i["id"] == "ip_address")
        self.assertEqual(ip_ind["status"], "detected")
        self.assertTrue(res["features"]["is_ip"])
        self.assertIn("Obfuscated Dotted IPv4", res["features"]["ip_type"])

    def test_expanded_multilevel_tlds(self):
        """Multi-level ccSLDs like .gov.in and .co.za should correctly isolate the registered apex domain."""
        res_in = analyze_url("https://sub.portal.gov.in/service")
        self.assertEqual(res_in["features"]["root_domain"], "portal.gov.in")
        self.assertEqual(res_in["features"]["subdomains"], ["sub"])
        self.assertEqual(res_in["features"]["effective_subdomain_count"], 1)

        res_za = analyze_url("https://login.bank.co.za/auth")
        self.assertEqual(res_za["features"]["root_domain"], "bank.co.za")
        self.assertEqual(res_za["features"]["subdomains"], ["login"])
        self.assertEqual(res_za["features"]["effective_subdomain_count"], 1)


if __name__ == "__main__":
    unittest.main()
