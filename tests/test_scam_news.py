import unittest
from unittest.mock import Mock, patch

import requests

from scam_news import (
    FEEDS,
    FRAUD_STATISTICS,
    _is_allowed_url,
    fetch_scam_news,
    fraud_statistics,
    country_complaint_statistics,
    wire_destination_statistics,
    fraud_resilience_rankings,
    parse_singapore_police_news,
    scam_centre_hubs,
    ai_scam_alerts,
    safety_alerts,
    parse_feed,
    parse_certin_advisories,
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
          <link>https://pib.gov.in/story</link>
          <pubDate>Wed, 30 Dec 2026 10:00:00 GMT</pubDate>
        </item></channel></rss>"""
        good.raise_for_status.return_value = None
        bad = Mock()
        bad.raise_for_status.side_effect = requests.Timeout("timeout")
        get.side_effect = [good] + [bad] * (len(FEEDS) + 1)

        result = fetch_scam_news()
        self.assertEqual(len(result["sources"]), len(FEEDS) + 2)
        self.assertGreaterEqual(len(result["articles"]), 1)
        self.assertEqual(result["sources"][0]["status"], "Available")
        self.assertEqual(result["sources"][1]["status"], "Temporarily unavailable")

    def test_certin_advisory_listing_extracts_only_official_relevant_links(self):
        html = b"""<html><body>
          <a href="/s2cMainServlet?VLCODE=CIAD-2026-0062&amp;pageid=PUBVLNOTES02">
            Abuse of Business Payment Workflows and Use of AI-Driven Agentic Offensive Frameworks across Sectors
          </a>
          <a href="https://evil.example/critical-ransomware">Critical Ransomware Advisory</a>
          <a href="/s2cMainServlet?VLCODE=CIAD-2026-0067&amp;pageid=PUBVLNOTES02">
            Multiple Vulnerabilities in Apple Products
          </a>
          <a href="/s2cMainServlet?pageid=ABOUT">About CERT-In</a>
        </body></html>"""
        items = parse_certin_advisories(html)
        self.assertEqual(len(items), 2)
        self.assertTrue(all("cert-in.org.in" in x["url"] for x in items))
        self.assertIn("AI-Driven Agentic", items[0]["title"])
        self.assertEqual(items[0]["source"], "CERT-In — official advisory listing")

    def test_statistics_are_separately_sourced_and_not_combined(self):
        stats = fraud_statistics()
        self.assertEqual(len(stats), 5)
        self.assertEqual(stats[0]["value"], "US$442bn")
        self.assertTrue(any(item["region"] == "SINGAPORE" and item["value"] == "S$913.1m" for item in stats))
        self.assertIn("not a count", stats[0]["method"])
        self.assertTrue(all(item["url"].startswith("https://") for item in stats))
        self.assertTrue(all(item.get("period") and item.get("source") for item in stats))

    def test_country_complaints_are_labelled_as_complainants_not_offenders(self):
        rows = country_complaint_statistics()
        self.assertEqual(rows[0], {"country": "Canada", "complaints": 7479})
        self.assertEqual(rows[1], {"country": "India", "complaints": 5879})
        self.assertEqual(len(rows), 20)
        self.assertEqual(rows[-1], {"country": "Italy", "complaints": 918})

    def test_wire_destination_ranking_and_resilience_index_are_source_attributed(self):
        destinations = wire_destination_statistics()
        self.assertEqual(destinations[0], {"country_or_territory": "Hong Kong", "reported_transactions": 1858})
        self.assertEqual(len(destinations), 10)
        index = fraud_resilience_rankings()
        self.assertEqual(index["coverage"], 112)
        self.assertEqual(index["most_protected"][0], "Luxembourg")
        self.assertIn("India", index["least_safeguarded_group"])
        self.assertIn("not a count", index["method"].lower())

    def test_singapore_police_news_parser_keeps_only_official_fraud_headlines(self):
        html = b"""<html><body>
          <a href="/media-hub/news/2026/12/20261231_police_investigate_151_scammers_and_money_mules">
            Police investigate 151 Scammers And Money Mules In Islandwide Enforcement Operation
          </a>
          <a href="https://fake.example/media-hub/news/2026/12/20261231_scam-alert">
            Scam alert from an untrusted website
          </a>
          <a href="/media-hub/news/2026/12/20261230_police_update_on_cybersecurity_incident">
            Police Update On Cybersecurity Incident Involving Two Police eServices
          </a>
        </body></html>"""
        items = parse_singapore_police_news(html)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["region"], "Singapore")
        self.assertEqual(items[0]["date_label"], "31 Dec 2026")
        self.assertTrue(items[0]["url"].startswith("https://www.police.gov.sg/"))

    def test_scam_centre_hubs_have_sources_and_are_not_a_people_ranking(self):
        rows = scam_centre_hubs()
        self.assertIn("Cambodia", [x["location"] for x in rows])
        self.assertIn("Myanmar", [x["location"] for x in rows])
        self.assertIn("Other regions", [x["location"] for x in rows])
        self.assertTrue(all(x["url"].startswith("https://") for x in rows))

    def test_ai_scams_have_specific_prevention_advice(self):
        alerts = ai_scam_alerts()
        self.assertGreaterEqual(len(alerts), 6)
        self.assertTrue(any("voice-clone" in x["title"].lower() for x in alerts))
        self.assertTrue(all(x.get("action") and x.get("source") for x in alerts))

    def test_safety_alerts_include_phone_number_upi_and_otp_guidance(self):
        alerts = " ".join(safety_alerts()).lower()
        self.assertIn("phone number", alerts)
        self.assertIn("upi", alerts)
        self.assertIn("otp", alerts)


if __name__ == "__main__":
    unittest.main()
