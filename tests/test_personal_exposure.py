import unittest
from unittest.mock import Mock

import requests

from personal_exposure import (
    ExposureProviderError,
    build_recovery_plan,
    hibp_configured,
    normalise_email,
    search_email_exposure,
)


API_KEY = "a" * 32


class PersonalExposureTests(unittest.TestCase):
    def test_email_is_normalised_and_validated(self):
        self.assertEqual(normalise_email(" User@Example.com "), "user@example.com")
        with self.assertRaises(ValueError):
            normalise_email("not-an-email")

    def test_hibp_key_must_be_a_32_character_hex_value(self):
        self.assertTrue(hibp_configured(API_KEY))
        self.assertFalse(hibp_configured("not-a-key"))
        self.assertFalse(hibp_configured("a" * 31))

    def test_breach_search_sends_authorised_request_and_returns_recovery_plan(self):
        response = Mock()
        response.status_code = 200
        response.json.return_value = [{
            "Name": "ExampleBreach",
            "Title": "Example Breach",
            "Domain": "example.com",
            "BreachDate": "2025-01-01",
            "AddedDate": "2025-02-01T00:00:00Z",
            "DataClasses": ["Email addresses", "Passwords", "Phone numbers"],
            "IsVerified": True,
            "IsStealerLog": False,
            "IsMalware": False,
        }]
        session = Mock()
        session.get.return_value = response

        result = search_email_exposure(
            "User@Example.com", API_KEY, display_name="Sam Example", session=session
        )

        self.assertEqual(result["status"], "Exposure found")
        self.assertEqual(result["email"], "user@example.com")
        self.assertEqual(result["recovery_plan"]["risk"], "High exposure")
        self.assertIn("Change reused passwords", [a["title"] for a in result["recovery_plan"]["actions"]])
        self.assertIn("Protect your mobile number", [a["title"] for a in result["recovery_plan"]["actions"]])
        self.assertEqual(result["source"], "Have I Been Pwned")
        args, kwargs = session.get.call_args
        self.assertIn("user%40example.com", args[0])
        self.assertEqual(kwargs["headers"]["hibp-api-key"], API_KEY)
        self.assertEqual(kwargs["params"], {"truncateResponse": "false"})
        self.assertTrue(all("password" not in key.lower() for breach in result["breaches"] for key in breach))

    def test_no_match_is_a_successful_report_not_a_provider_failure(self):
        response = Mock()
        response.status_code = 404
        session = Mock()
        session.get.return_value = response
        result = search_email_exposure("user@example.com", API_KEY, session=session)
        self.assertTrue(result["success"])
        self.assertEqual(result["status"], "No known match")
        self.assertEqual(result["breaches"], [])
        self.assertEqual(result["recovery_plan"]["risk"], "No known match")

    def test_api_key_is_required_before_provider_request(self):
        session = Mock()
        with self.assertRaises(ExposureProviderError):
            search_email_exposure("user@example.com", "", session=session)
        session.get.assert_not_called()

    def test_unauthorised_key_does_not_return_a_false_clean_result(self):
        response = Mock()
        response.status_code = 401
        session = Mock()
        session.get.return_value = response
        with self.assertRaises(ExposureProviderError):
            search_email_exposure("user@example.com", API_KEY, session=session)

    def test_rate_limit_does_not_return_a_false_clean_result(self):
        response = Mock()
        response.status_code = 429
        session = Mock()
        session.get.return_value = response
        with self.assertRaises(ExposureProviderError):
            search_email_exposure("user@example.com", API_KEY, session=session)

    def test_network_failure_is_reported_without_consuming_a_report(self):
        session = Mock()
        session.get.side_effect = requests.Timeout("timed out")
        with self.assertRaises(ExposureProviderError):
            search_email_exposure("user@example.com", API_KEY, session=session)

    def test_recovery_plan_is_personalised_by_data_categories(self):
        plan = build_recovery_plan([{
            "data_classes": ["Credit cards", "Dates of birth", "Security questions and answers"],
            "is_stealer_log": False,
            "is_malware": False,
        }], "Example User")
        self.assertEqual(plan["greeting"], "Recovery guidance for Example User")
        self.assertEqual(plan["risk"], "High exposure")
        titles = [item["title"] for item in plan["actions"]]
        self.assertIn("Contact your bank or card provider", titles)
        self.assertIn("Watch for identity-based scams", titles)
        self.assertIn("Replace exposed security answers", titles)


if __name__ == "__main__":
    unittest.main()
