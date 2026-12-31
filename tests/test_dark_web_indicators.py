import unittest

from dark_web_indicators import assess_dark_web_indicators, assess_dark_web_record


class DarkWebIndicatorTests(unittest.TestCase):
    def test_onion_address_is_a_strong_indicator(self):
        onion = "a" * 56 + ".onion"
        result = assess_dark_web_indicators("Visit https://" + onion + "/login")
        self.assertEqual(result["status"], "POTENTIAL DARK-WEB INDICATORS")
        self.assertIn("DARK_WEB_ONION_LINK", result["signal_keys"])
        self.assertFalse(result["live_dark_web_feed_configured"])

    def test_stolen_credentials_for_sale_are_flagged(self):
        result = assess_dark_web_indicators(
            "Login credentials for sale on darknet market"
        )
        self.assertIn("DARK_WEB_STOLEN_CREDENTIALS", result["signal_keys"])

    def test_database_dump_is_flagged(self):
        result = assess_dark_web_indicators(
            "Leaked customer database dump advertised for sale"
        )
        self.assertIn("DARK_WEB_DATABASE_DUMP", result["signal_keys"])

    def test_ransomware_leak_site_is_flagged(self):
        result = assess_dark_web_indicators(
            "Ransomware group says stolen data will be published on its leak site"
        )
        self.assertIn("DARK_WEB_RANSOMWARE_LEAK", result["signal_keys"])

    def test_access_broker_is_flagged(self):
        result = assess_dark_web_indicators(
            "Initial access broker offers RDP access for sale to a company network"
        )
        self.assertIn("DARK_WEB_INITIAL_ACCESS_BROKER", result["signal_keys"])

    def test_pii_leak_claim_is_flagged(self):
        result = assess_dark_web_indicators(
            "Aadhaar and PAN card records leaked database for sale"
        )
        self.assertIn("DARK_WEB_PII_EXPOSURE", result["signal_keys"])

    def test_dark_web_term_alone_is_not_a_strong_indicator(self):
        result = assess_dark_web_indicators(
            "I read an article about the dark web yesterday."
        )
        self.assertTrue(result["mention_only"])
        self.assertEqual(result["signals"], [])
        self.assertIn("NO STRONG INDICATOR", result["status"])

    def test_no_match_is_not_a_safety_certificate(self):
        result = assess_dark_web_indicators("Your appointment is confirmed.")
        self.assertEqual(result["signals"], [])
        self.assertFalse(result["live_dark_web_feed_configured"])
        self.assertIn("not confirmation", result["verification"])

    def test_only_explicit_dark_web_source_match_is_provider_match(self):
        match = assess_dark_web_indicators(
            "No dark web text in body",
            [{"Source": "Dark Web Intelligence API", "Result": "Match"}],
        )
        self.assertIn("DARK_WEB_PROVIDER_MATCH", match["signal_keys"])
        no_match = assess_dark_web_indicators(
            "No dark web text in body",
            [{"Source": "VirusTotal", "Result": "Match"}],
        )
        self.assertNotIn("DARK_WEB_PROVIDER_MATCH", no_match["signal_keys"])

    def test_file_record_scans_filename_and_provider_fields_only(self):
        result = assess_dark_web_record({
            "type": "file",
            "indicator": "customer-db-dump.txt",
            "file_name": "customer-db-dump.txt",
            "findings": [],
        })
        self.assertIn("DARK_WEB_DATABASE_DUMP", result["signal_keys"])


if __name__ == "__main__":
    unittest.main()
