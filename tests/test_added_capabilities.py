import unittest
from unittest.mock import Mock, patch

from gtr_enhancements import (
    extract_domain, is_cve, is_amtso_phishing_test_page,
    urlscan_configured, validate_public_url,
    summarise_urlscan_result, fetch_urlscan_result,
)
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


    def test_urlscan_result_summary_keeps_only_safe_explanatory_fields(self):
        payload = {
            "task": {"uuid": "0196d976-07f6-7aae-8a57-aa019145f31c", "visibility": "unlisted"},
            "page": {
                "title": "Example sign-in",
                "domain": "login.example.com",
                "url": "https://login.example.com/signin?token=secret",
                "status": "200",
                "redirected": "false",
                "ip": "203.0.113.10",
                "country": "IN",
                "server": "ExampleServer",
            },
            "lists": {
                "domains": ["login.example.com", "cdn.example.net"],
                "ips": ["203.0.113.10"],
            },
            "data": {
                "requests": [{"request": 1}, {"request": 2}],
                "redirects": [{"url": "https://login.example.com/signin"}],
                "inputNames": ["username", "password"],
                "inputTypes": ["text", "password"],
                "cookies": [{"name": "session", "value": "do-not-export"}],
            },
            "meta": {"processors": {"download": {"data": [{"filename": "sample.exe"}]}}},
            "verdicts": {
                "urlscan": {
                    "score": 42,
                    "categories": ["phishing"],
                    "brands": [{"name": "Example Bank"}],
                    "malicious": True,
                }
            },
        }
        summary = summarise_urlscan_result(payload)
        self.assertEqual(summary["final_domain"], "login.example.com")
        self.assertEqual(summary["verdict_score"], 42)
        self.assertEqual(summary["categories"], ["phishing"])
        self.assertEqual(summary["brand_detections"], ["Example Bank"])
        self.assertFalse(summary["redirected"])
        self.assertTrue(summary["sensitive_fields_detected"])
        self.assertEqual(summary["request_count"], 2)
        self.assertEqual(summary["download_count"], 1)
        self.assertNotIn("cookies", summary)
        self.assertNotIn("token=secret", str(summary))

    @patch("gtr_enhancements.requests.get")
    def test_urlscan_result_api_uses_key_and_reports_pending_scan(self, get):
        response = Mock()
        response.status_code = 404
        get.return_value = response
        result = fetch_urlscan_result(
            "0196d976-07f6-7aae-8a57-aa019145f31c",
            {"api_key": "long-enough-example-api-key"},
        )
        self.assertEqual(result["status"], "pending")
        self.assertEqual(get.call_args.kwargs["headers"]["API-Key"], "long-enough-example-api-key")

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
