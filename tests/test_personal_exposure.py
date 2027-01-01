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



    def test_leakcheck_public_match_returns_metadata_and_recovery_guidance(self):
        response = Mock()
        response.status_code = 200
        response.json.return_value = {
            "success": True,
            "found": 3,
            "fields": ["username", "password", "address"],
            "sources": [
                {"name": "ExampleBreach", "date": "2024-05"},
                {"name": "AnotherBreach", "date": "2023-02"},
            ],
        }
        session = Mock()
        session.get.return_value = response

        from personal_exposure import search_email_exposure_public
        result = search_email_exposure_public(
            " User@Example.com ", display_name="Sam Example", session=session
        )

        self.assertEqual(result["email"], "user@example.com")
        self.assertEqual(result["source"], "LeakCheck Public API")
        self.assertEqual(result["recovery_plan"]["breach_count"], 3)
        self.assertEqual(len(result["breaches"]), 2)
        self.assertIn("password", result["recovery_plan"]["matched_data_classes"])
        self.assertEqual(result["recovery_plan"]["risk"], "High exposure")
        self.assertIn(
            "Change reused passwords",
            [action["title"] for action in result["recovery_plan"]["actions"]],
        )
        args, kwargs = session.get.call_args
        self.assertEqual(args[0], "https://leakcheck.io/api/public")
        self.assertEqual(kwargs["params"], {"check": "user@example.com"})
        self.assertNotIn("hibp-api-key", kwargs["headers"])
        self.assertNotIn("password", str(result["breaches"]).lower())

    def test_leakcheck_public_not_found_is_a_successful_clean_report(self):
        response = Mock()
        response.status_code = 200
        response.json.return_value = {"success": False, "error": "Not found"}
        session = Mock()
        session.get.return_value = response

        from personal_exposure import search_email_exposure_public
        result = search_email_exposure_public("user@example.com", session=session)

        self.assertTrue(result["success"])
        self.assertEqual(result["status"], "No known match")
        self.assertEqual(result["recovery_plan"]["breach_count"], 0)
        self.assertEqual(result["recovery_plan"]["risk"], "No known match")

    def test_leakcheck_rate_limit_is_not_reported_as_no_match(self):
        response = Mock()
        response.status_code = 429
        response.json.return_value = {"success": False, "error": "Too many requests"}
        session = Mock()
        session.get.return_value = response

        from personal_exposure import search_email_exposure_public
        with self.assertRaises(ExposureProviderError):
            search_email_exposure_public("user@example.com", session=session)

    def test_leakcheck_invalid_query_does_not_consume_report(self):
        response = Mock()
        response.status_code = 200
        response.json.return_value = {"success": False, "error": "Invalid email"}
        session = Mock()
        session.get.return_value = response

        from personal_exposure import search_email_exposure_public
        with self.assertRaises(ExposureProviderError):
            search_email_exposure_public("user@example.com", session=session)

\nif __name__ == "__main__":
    unittest.main()
