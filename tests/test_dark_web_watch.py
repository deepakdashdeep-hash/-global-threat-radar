import unittest
from unittest.mock import Mock

import requests

from dark_web_watch import (
    fetch_ransomware_live_victims,
    match_watch_terms,
    parse_victims_payload,
)


class DarkWebWatchTests(unittest.TestCase):
    def test_requires_server_side_key_and_makes_no_request_without_it(self):
        session = Mock()
        result = fetch_ransomware_live_victims("", session=session)
        self.assertFalse(result["configured"])
        self.assertEqual(result["status"], "Not configured")
        session.get.assert_not_called()

    def test_parses_ransomware_live_claim_and_never_exposes_clickable_onion_url(self):
        payload = {
            "count": 1,
            "victims": [{
                "id": "victim-123",
                "website": "example.in",
                "group": "ExampleGroup",
                "discovered": "2027-01-01T05:30:00+00:00",
                "country": "IN",
                "activity": "Financial services",
                "description": "A group claims to have published files.",
                "post_url": "http://exampleabcdefghijklmnopqrstuv234567abcdefghijklmnopqrstuv.onion/post/1",
            }],
        }
        items = parse_victims_payload(payload)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["website"], "example.in")
        self.assertTrue(items[0]["is_dark_web_source_match"])
        self.assertEqual(items[0]["source"], "Ransomware.live")
        self.assertEqual(items[0]["post_reference"], "Tor onion post reference withheld (not opened)")
        self.assertNotIn("post_url", items[0])
        self.assertIn("not independently verified", items[0]["verification"].lower())

    def test_deduplicates_records(self):
        row = {"id": "same", "website": "example.com", "group": "Test"}
        self.assertEqual(len(parse_victims_payload({"victims": [row, row]})), 1)

    def test_ignores_unexpected_payload(self):
        self.assertEqual(parse_victims_payload({"unexpected": []}), [])
        self.assertEqual(parse_victims_payload("not a list"), [])

    def test_calls_official_api_with_key_and_month_parameters(self):
        session = Mock()
        response = Mock()
        response.url = "https://api-pro.ransomware.live/victims?year=2027&month=01"
        response.content = b'{"victims":[]}'
        response.json.return_value = {"victims": []}
        response.raise_for_status.return_value = None
        session.get.return_value = response

        result = fetch_ransomware_live_victims(
            "test-secret", year=2027, month=1, session=session
        )
        self.assertEqual(result["status"], "No reported victim posts for this month")
        args, kwargs = session.get.call_args
        self.assertEqual(args[0], "https://api-pro.ransomware.live/victims")
        self.assertEqual(kwargs["headers"]["X-API-KEY"], "test-secret")
        self.assertEqual(kwargs["params"], {"year": 2027, "month": "01"})
        self.assertFalse(kwargs["allow_redirects"])

    def test_rejects_redirect_or_non_provider_host(self):
        session = Mock()
        response = Mock()
        response.url = "https://attacker.example/steal"
        response.content = b'{"victims":[]}'
        response.json.return_value = {"victims": []}
        response.raise_for_status.return_value = None
        session.get.return_value = response
        result = fetch_ransomware_live_victims(
            "test-secret", year=2027, month=1, session=session
        )
        self.assertEqual(result["status"], "Temporarily unavailable")
        self.assertIn("official Ransomware.live API host", result["message"])

    def test_watch_terms_match_company_domain_group_and_sector(self):
        items = [
            {"website": "example.in", "group": "Group A", "sector": "Banking", "description": "Claim"},
            {"website": "other.example", "group": "Group B", "sector": "Retail", "description": "Claim"},
        ]
        matches = match_watch_terms(items, ["example.in", "banking"])
        self.assertEqual(len(matches), 1)
        self.assertEqual(set(matches[0]["matched_watch_terms"]), {"example.in", "banking"})

    def test_short_watch_terms_are_ignored(self):
        items = [{"website": "ab.com", "group": "none", "sector": "none", "description": "none"}]
        self.assertEqual(match_watch_terms(items, ["ab"]), [])


if __name__ == "__main__":
    unittest.main()
