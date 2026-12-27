import unittest
from unittest.mock import Mock, patch

from threat_alerts import (
    email_alerts_configured,
    send_threat_alert,
    should_send_threat_alert,
)


class ThreatAlertTests(unittest.TestCase):
    def setUp(self):
        self.settings = {
            "enabled": True,
            "resend_api_key": "re_test_sending_key",
            "from_email": "GTR Alerts <alerts@example.com>",
        }
        self.red_report = {
            "indicator": "bad.example",
            "type": "domain",
            "findings": [
                {
                    "Source": "ThreatFox",
                    "Result": "Match",
                    "Details": "Threat: malware · Malware: ExampleFamily",
                },
                {
                    "Source": "VirusTotal",
                    "Result": "No match",
                    "Details": "0 malicious · 0 suspicious · 70 engines",
                },
            ],
        }
        self.clean_report = {
            "indicator": "example.com",
            "type": "domain",
            "findings": [
                {"Source": "ThreatFox", "Result": "No match", "Details": "No record"},
                {"Source": "VirusTotal", "Result": "No match", "Details": "No record"},
            ],
        }

    def test_configuration_requires_enabled_flag_and_sending_key(self):
        self.assertTrue(email_alerts_configured(self.settings))
        self.assertFalse(email_alerts_configured({**self.settings, "enabled": False}))
        self.assertFalse(email_alerts_configured({**self.settings, "resend_api_key": "invalid"}))
        self.assertFalse(email_alerts_configured({**self.settings, "from_email": ""}))

    def test_only_complete_red_report_is_alert_worthy(self):
        self.assertTrue(should_send_threat_alert(self.red_report, report_complete=True))
        self.assertFalse(should_send_threat_alert(self.red_report, report_complete=False))
        self.assertFalse(should_send_threat_alert(self.clean_report, report_complete=True))
        family_report = {**self.red_report, "type": "malware_family"}
        self.assertFalse(should_send_threat_alert(family_report, report_complete=True))
        self.assertFalse(should_send_threat_alert({}, report_complete=True))

    @patch("threat_alerts.requests.post")
    def test_sends_only_to_verified_account_recipient_and_uses_idempotency(self, post):
        response = Mock()
        response.raise_for_status.return_value = None
        post.return_value = response

        status = send_threat_alert(
            "Owner@Example.com",
            self.red_report,
            self.settings,
            idempotency_id="attempt-123",
        )

        self.assertEqual(status, "sent")
        args, kwargs = post.call_args
        self.assertEqual(args[0], "https://api.resend.com/emails")
        self.assertEqual(kwargs["json"]["to"], ["owner@example.com"])
        self.assertEqual(kwargs["headers"]["Idempotency-Key"], "gtr-threat-alert-attempt-123")
        self.assertIn("THREAT-RELATED REPORT FOUND", kwargs["json"]["text"])
        self.assertIn("bad.example", kwargs["json"]["html"])

    @patch("threat_alerts.requests.post")
    def test_no_email_is_sent_for_clean_report(self, post):
        status = send_threat_alert(
            "owner@example.com", self.clean_report, self.settings, "attempt-456"
        )
        self.assertEqual(status, "not_threat")
        post.assert_not_called()

    @patch("threat_alerts.requests.post")
    def test_provider_error_is_reported_without_raising(self, post):
        import requests
        post.side_effect = requests.Timeout("timed out")
        status = send_threat_alert(
            "owner@example.com", self.red_report, self.settings, "attempt-789"
        )
        self.assertEqual(status, "failed")


if __name__ == "__main__":
    unittest.main()
