import unittest

from auth_utils import (
    access_control_configured,
    access_role_for_email,
    unlimited_access_for_role,
    approved_email_list,
    google_auth_configured,
    verified_google_identity,
)


class GoogleAuthUtilsTests(unittest.TestCase):
    def test_google_auth_configured_requires_all_settings(self):
        settings = {
            "redirect_uri": "https://example.streamlit.app/oauth2callback",
            "cookie_secret": "long-random-cookie-secret",
            "client_id": "client-id",
            "client_secret": "client-secret",
            "server_metadata_url": "https://accounts.google.com/.well-known/openid-configuration",
        }
        self.assertTrue(google_auth_configured(settings))
        del settings["client_secret"]
        self.assertFalse(google_auth_configured(settings))

    def test_verified_google_identity_accepts_verified_email(self):
        ok, email = verified_google_identity({
            "sub": "google-subject-123",
            "email": "Person@Example.com",
            "email_verified": True,
        })
        self.assertTrue(ok)
        self.assertEqual(email, "person@example.com")

    def test_unverified_or_missing_identity_is_rejected(self):
        cases = [
            {"sub": "123", "email": "person@example.com", "email_verified": False},
            {"sub": "", "email": "person@example.com", "email_verified": True},
            {"sub": "123", "email": "", "email_verified": True},
            {"email": "person@example.com", "email_verified": True},
        ]
        for user in cases:
            with self.subTest(user=user):
                self.assertEqual(verified_google_identity(user), (False, user.get("email", "").lower()))

    def test_untrusted_profile_object_is_rejected(self):
        self.assertEqual(verified_google_identity(None), (False, ""))


class AccessControlTests(unittest.TestCase):
    def setUp(self):
        self.settings = {
            "owner_email": "owner@example.com",
            "allowed_emails": ["Researcher@Example.com", "analyst@example.com"],
        }

    def test_access_control_requires_owner_and_list_allowlist(self):
        self.assertTrue(access_control_configured(self.settings))
        self.assertFalse(access_control_configured({"allowed_emails": []}))
        self.assertFalse(access_control_configured({
            "owner_email": "owner@example.com",
            "allowed_emails": "user@example.com",
        }))

    def test_owner_role_is_case_insensitive(self):
        self.assertEqual(access_role_for_email("OWNER@EXAMPLE.COM", self.settings), "owner")

    def test_approved_user_role_is_case_insensitive(self):
        self.assertEqual(access_role_for_email("RESEARCHER@example.com", self.settings), "user")

    def test_unlisted_or_invalid_email_is_denied(self):
        self.assertIsNone(access_role_for_email("visitor@example.com", self.settings))
        self.assertIsNone(access_role_for_email("", self.settings))
        self.assertIsNone(access_role_for_email("not-an-email", self.settings))
        self.assertIsNone(access_role_for_email("owner@example.com", {}))

    def test_approved_email_list_is_normalised_and_deduplicated(self):
        settings = {
            "owner_email": "OWNER@example.com",
            "allowed_emails": [
                "Researcher@Example.com",
                "researcher@example.com",
                "owner@example.com",
                "not-an-email",
            ],
        }
        self.assertEqual(approved_email_list(settings), ["researcher@example.com"])


class OwnerQuotaExemptionTests(unittest.TestCase):
    def test_only_owner_role_has_unlimited_investigations(self):
        self.assertTrue(unlimited_access_for_role("owner"))
        self.assertFalse(unlimited_access_for_role("user"))
        self.assertFalse(unlimited_access_for_role(None))


class DailyQuotaLogicTests(unittest.TestCase):
    def test_complete_report_requires_all_primary_sources(self):
        from usage_limiter import report_is_complete

        complete = {
            "type": "domain",
            "findings": [
                {"Source": "ThreatFox", "Result": "No match"},
                {"Source": "VirusTotal", "Result": "Match"},
            ],
        }
        self.assertTrue(report_is_complete(complete))

    def test_incomplete_or_unconfigured_provider_does_not_count(self):
        from usage_limiter import report_is_complete

        incomplete = {
            "type": "domain",
            "findings": [
                {"Source": "ThreatFox", "Result": "No match"},
                {"Source": "VirusTotal", "Result": "Unavailable"},
            ],
        }
        unconfigured = {
            "type": "hash",
            "findings": [{"Source": "VirusTotal", "Result": "Not configured"}],
        }
        self.assertFalse(report_is_complete(incomplete))
        self.assertFalse(report_is_complete(unconfigured))
        self.assertFalse(report_is_complete({"type": "domain", "findings": []}))

    def test_ip_report_requires_registry_and_routing_enrichment(self):
        from usage_limiter import report_is_complete

        result = {
            "type": "ip",
            "findings": [
                {"Source": "AbuseIPDB", "Result": "No reports"},
                {"Source": "ThreatFox", "Result": "No match"},
            ],
        }
        profile = {"sources": [{"name": "RDAP"}, {"name": "RIPEstat"}]}
        partial_profile = {"sources": [{"name": "RDAP"}]}
        self.assertTrue(report_is_complete(result, profile))
        self.assertFalse(report_is_complete(result, partial_profile))
        self.assertFalse(report_is_complete(result))

    def test_india_calendar_date(self):
        from datetime import date, datetime, timezone
        from usage_limiter import india_calendar_date

        self.assertEqual(india_calendar_date(date(2026, 12, 27)), "2026-12-27")
        # 18:45 UTC is 00:15 the next day in India.
        self.assertEqual(
            india_calendar_date(datetime(2026, 12, 27, 18, 45, tzinfo=timezone.utc)),
            "2026-12-28",
        )


if __name__ == "__main__":
    unittest.main()
