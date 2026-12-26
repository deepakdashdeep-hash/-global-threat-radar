import unittest

from risk_engine import assess_risk


class RiskAssessmentTests(unittest.TestCase):
    def test_single_malwarebazaar_match_is_reported_without_fake_score(self):
        result = {
            "type": "hash",
            "findings": [
                {"Source": "ThreatFox", "Result": "No match", "Details": "No current exact record."},
                {"Source": "VirusTotal", "Result": "Not configured", "Details": "API key missing."},
                {"Source": "MalwareBazaar", "Result": "Match", "Details": "WannaCry sample."},
            ],
        }
        assessment = assess_risk(result)
        self.assertEqual(assessment["label"], "Reported / suspicious")
        self.assertEqual(assessment["score"], "—")
        self.assertIn("1 source", assessment["confidence"])

    def test_no_match_plus_provider_error_is_inconclusive(self):
        result = {
            "type": "ip",
            "findings": [
                {"Source": "ThreatFox", "Result": "No match"},
                {"Source": "AbuseIPDB", "Result": "Unavailable"},
            ],
        }
        assessment = assess_risk(result)
        self.assertEqual(assessment["label"], "Inconclusive — partial source coverage")
        self.assertEqual(assessment["score"], "—")

    def test_no_match_from_all_queried_sources_does_not_create_score(self):
        result = {
            "type": "ip",
            "findings": [
                {"Source": "ThreatFox", "Result": "No match"},
                {"Source": "AbuseIPDB", "Result": "No reports"},
            ],
        }
        assessment = assess_risk(result)
        self.assertEqual(assessment["label"], "No match in queried sources")
        self.assertEqual(assessment["score"], "—")


if __name__ == "__main__":
    unittest.main()
