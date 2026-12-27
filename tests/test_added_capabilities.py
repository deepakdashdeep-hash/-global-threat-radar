import unittest

from gtr_enhancements import extract_domain, is_cve, is_amtso_phishing_test_page, urlscan_configured, validate_public_url
from usage_limiter import report_is_complete


class GTRAddedCapabilityTests(unittest.TestCase):
    def test_domain_extraction(self):
        self.assertEqual(extract_domain("https://www.example.com/path?q=1"), "www.example.com")
        self.assertEqual(extract_domain("example.com:443/path"), "example.com")
        self.assertIsNone(extract_domain("192.0.2.10"))
        self.assertIsNone(extract_domain("printer.local"))
        self.assertIsNone(extract_domain("localhost"))

    def test_amtso_phishing_test_page_is_recognised_as_a_safe_test_fixture(self):
        self.assertTrue(is_amtso_phishing_test_page("https://www.amtso.org/feature-settings-check-phishing-page/"))
        self.assertFalse(is_amtso_phishing_test_page("https://amtso.org/about-amtso/"))
        self.assertFalse(is_amtso_phishing_test_page("https://fake-amtso.org/feature-settings-check-phishing-page/"))

    def test_cve_format(self):
        self.assertTrue(is_cve("CVE-2024-3400"))
        self.assertFalse(is_cve("CVE-24-3400"))

    def test_cve_report_completion_statuses(self):
        self.assertTrue(report_is_complete({
            "type": "cve",
            "findings": [
                {"Source": "CISA KEV", "Result": "Known exploited"},
                {"Source": "FIRST EPSS", "Result": "Informational"},
            ],
        }))
        self.assertFalse(report_is_complete({
            "type": "cve",
            "findings": [
                {"Source": "CISA KEV", "Result": "No match"},
                {"Source": "FIRST EPSS", "Result": "Unavailable"},
            ],
        }))

    def test_urlscan_validation_and_configuration(self):
        self.assertFalse(urlscan_configured({}))
        self.assertTrue(urlscan_configured({"api_key": "long-enough-example-api-key"}))
        self.assertEqual(validate_public_url("https://example.com/login"), "https://example.com/login")
        self.assertIsNone(validate_public_url("file:///etc/passwd"))
        self.assertIsNone(validate_public_url("http://localhost/admin"))
        self.assertIsNone(validate_public_url("http://192.168.1.10/"))
        self.assertIsNone(validate_public_url("https://user:pass@example.com/"))


if __name__ == "__main__":
    unittest.main()
