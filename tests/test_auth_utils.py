import unittest

from auth_utils import (
    access_control_configured,
    access_role_for_email,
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


if __name__ == "__main__":
    unittest.main()
