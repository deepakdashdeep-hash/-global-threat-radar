import unittest

from auth_utils import google_auth_configured, verified_google_identity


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


if __name__ == "__main__":
    unittest.main()
