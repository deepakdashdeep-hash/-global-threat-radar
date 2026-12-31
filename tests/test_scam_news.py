import unittest
from unittest.mock import Mock, patch

import requests

from scam_news import (
    FEEDS,
    FRAUD_STATISTICS,
    _is_allowed_url,
    fetch_scam_news,
    fraud_statistics,
    parse_feed,
)


class ScamNewsTests(unittest.TestCase):
    def setUp(self):
        self.feed = {
            "name": "Test Authority",
            "region": "Global",
            "url": "https://news.example.gov/rss.xml",
            "domains": ("example.gov",),
        }

    def test_parses_relevant_rss_and_ignores_unrelated_and_untrusted_links(self):
        xml = b"""<?xml version="1.0"?>
        <rss version="2.0"><channel>
          <item>
            <title>Police warn about online investment scam</title>
            <description>Victims were targeted by a fake trading platform.</description>
            <link>https://news.example.gov/fraud-alert</link>
            <pubDate>Wed, 30 Dec 2026 10:00:00 GMT</pubDate>
          </item>
          <item>
            <title>Weather update</title>
            <description>Heavy rain expected tomorrow.</description>
            <link>https://news.example.gov/weather</link>
          </item>
          <item>
            <title>Fraud alert with unsafe link</title>
            <description>Phishing warning.</description>
            <link>http://news.example.gov/unsafe</link>
          </item>
          <item>
            <title>Scam alert copied to an external website</title>
            <description>Fraud warning.</description>
            <link>https://fake-example.net/story</link>
          </item>
        </channel></rss>"""
        items = parse_feed(xml, self.feed)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["topic"], "Investment & crypto")
        self.assertEqual(items[0]["source"], "Test Authority")
        self.assertEqual(items[0]["region"], "Global")
        self.assertTrue(items[0]["is_official_source"])

    def test_parses_atom_feed_and_atom_link(self):
        xml = b"""<?xml version="1.0"?>
        <feed xmlns="http://www.w3.org/2005/Atom">
          <entry>
            <title>Cybercrime fraud network disrupted</title>
            <summary>Authorities investigate a financial crime network.</summary>
            <link rel="alternate" href="https://news.example.gov/story-2" />
            <updated>2026-12-30T12:00:00Z</updated>
          </entry>
        </feed>"""
        items = parse_feed(xml, self.feed)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["url"], "https://news.example.gov/story-2")
        self.assertEqual(items[0]["date_label"], "30 Dec 2026")

    def test_rejects_non_https_and_unlisted_domains(self):
        self.assertFalse(_is_allowed_url("http://example.gov/a", self.feed["domains"]))
        self.assertFalse(_is_allowed_url("https://example.net/a", self.feed["domains"]))
        self.assertFalse(_is_allowed_url("https://user:pass@example.gov/a", self.feed["domains"]))
        self.assertTrue(_is_allowed_url("https://sub.example.gov/a", self.feed["domains"]))

    @patch("scam_news.requests.get")
    def test_feed_fetch_is_resilient_when_some_sources_fail(self, get):
        good = Mock()
        good.content = b"""<rss><channel><item>
          <title>Latest scam warning</title>
          <description>Authorities warn of a phishing fraud campaign.</description>
          <link>https://www.interpol.int/story</link>
          <pubDate>Wed, 30 Dec 2026 10:00:00 GMT</pubDate>
        </item></channel></rss>"""
        good.raise_for_status.return_value = None
        bad = Mock()
        bad.raise_for_status.side_effect = requests.Timeout("timeout")
        get.side_effect = [good, bad, bad, bad]

        result = fetch_scam_news()
        self.assertEqual(len(result["sources"]), len(FEEDS))
        self.assertGreaterEqual(len(result["articles"]), 1)
        self.assertEqual(result["sources"][0]["status"], "Available")
        self.assertEqual(result["sources"][1]["status"], "Temporarily unavailable")

    def test_statistics_are_separately_sourced_and_not_combined(self):
        stats = fraud_statistics()
        self.assertEqual(len(stats), 4)
        self.assertEqual(stats[0]["value"], "US$442bn")
        self.assertIn("not a count", stats[0]["method"])
        self.assertTrue(all(item["url"].startswith("https://") for item in stats))
        self.assertTrue(all(item.get("period") and item.get("source") for item in stats))


if __name__ == "__main__":
    unittest.main()
