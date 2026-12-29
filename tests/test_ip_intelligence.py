import unittest
from unittest.mock import Mock, patch

from ip_intelligence import fetch_ip_registration_country


class IPRegistrationCountryTests(unittest.TestCase):
    def test_rejects_invalid_ip_without_network_call(self):
        with patch("ip_intelligence.requests.get") as get:
            result = fetch_ip_registration_country("not-an-ip")
        self.assertEqual(result["status"], "invalid_ip")
        get.assert_not_called()

    def test_rejects_private_ip_without_network_call(self):
        with patch("ip_intelligence.requests.get") as get:
            result = fetch_ip_registration_country("192.168.1.10")
        self.assertEqual(result["status"], "not_public")
        get.assert_not_called()

    def test_returns_country_and_direct_reference_links(self):
        response = Mock()
        response.status_code = 200
        response.json.return_value = {
            "country": "US",
            "name": "Example Network",
        }
        with patch("ip_intelligence.requests.get", return_value=response) as get:
            result = fetch_ip_registration_country("8.8.8.8")

        self.assertEqual(result["status"], "found")
        self.assertEqual(result["country_code"], "US")
        self.assertTrue(result["country"])
        self.assertEqual(result["network_name"], "Example Network")
        self.assertEqual(result["rdap_url"], "https://rdap.org/ip/8.8.8.8")
        self.assertEqual(result["ipinfo_url"], "https://ipinfo.io/8.8.8.8")
        self.assertIn("google.com/maps", result["country_map_url"])
        get.assert_called_once()

    def test_handles_registry_without_country_code(self):
        response = Mock()
        response.status_code = 200
        response.json.return_value = {"name": "Example Network"}
        with patch("ip_intelligence.requests.get", return_value=response):
            result = fetch_ip_registration_country("1.1.1.1")
        self.assertEqual(result["status"], "country_not_supplied")
        self.assertIsNone(result["country"])
        self.assertNotIn("country_map_url", result)


if __name__ == "__main__":
    unittest.main()
