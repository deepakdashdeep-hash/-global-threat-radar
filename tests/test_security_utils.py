import base64
import unittest
from unittest.mock import patch

from security_utils import (
    html_text, is_supabase_service_key, safe_display_filename,
)
from usage_limiter import public_beta_limits_ready
from usage_limiter import rate_limit_configured


class HtmlTextTests(unittest.TestCase):
    def test_escapes_html_markup_as_text(self):
        value = '<img src=x onerror="alert(1)">'
        escaped = html_text(value)
        self.assertEqual(escaped, '&lt;img src=x onerror=&quot;alert(1)&quot;&gt;')
        self.assertNotIn("<img", escaped)

    def test_escapes_ampersand_and_quotes(self):
        self.assertEqual(html_text("A & B 'test'"), "A &amp; B &#x27;test&#x27;")

    def test_plain_text_is_preserved(self):
        self.assertEqual(html_text("89.19.223.126"), "89.19.223.126")


class SupabaseServiceKeyTests(unittest.TestCase):

    def test_rate_limit_configuration_rejects_anon_jwt(self):
        def encode(value):
            return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")
        token = encode(b'{}') + "." + encode(b'{"role":"anon"}') + ".signature"
        self.assertFalse(rate_limit_configured({
            "supabase_url": "https://example.supabase.co",
            "secret_key": token,
        }))
        self.assertTrue(rate_limit_configured({
            "supabase_url": "https://example.supabase.co",
            "secret_key": "sb_secret_" + ("x" * 40),
        }))

    @staticmethod
    def _jwt_with_role(role):
        def encode(value):
            return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")
        header = encode(b'{"alg":"HS256","typ":"JWT"}')
        payload = encode(('{"role":"' + role + '"}').encode("utf-8"))
        return header + "." + payload + ".signature"

    def test_accepts_current_server_secret_key(self):
        self.assertTrue(is_supabase_service_key("sb_secret_" + ("x" * 40)))

    def test_accepts_legacy_service_role_jwt(self):
        self.assertTrue(is_supabase_service_key(self._jwt_with_role("service_role")))

    def test_rejects_anon_jwt_and_malformed_keys(self):
        self.assertFalse(is_supabase_service_key(self._jwt_with_role("anon")))
        self.assertFalse(is_supabase_service_key("eyJ-not-a-jwt"))
        self.assertFalse(is_supabase_service_key("sb_secret_short"))
        self.assertFalse(is_supabase_service_key(""))

    def test_public_beta_readiness_fails_closed_when_migration_missing(self):
        settings = {
            "supabase_url": "https://example.supabase.co",
            "secret_key": "sb_secret_" + ("x" * 40),
        }
        with patch("usage_limiter._rpc", side_effect=RuntimeError("function missing")):
            self.assertFalse(public_beta_limits_ready(settings))

    def test_public_beta_readiness_requires_true_database_response(self):
        settings = {
            "supabase_url": "https://example.supabase.co",
            "secret_key": "sb_secret_" + ("x" * 40),
        }
        with patch("usage_limiter._rpc", return_value=True) as rpc:
            self.assertTrue(public_beta_limits_ready(settings))
        rpc.assert_called_once_with(settings, "gtr_public_beta_limits_ready", {})


class SafeFilenameTests(unittest.TestCase):
    def test_removes_paths_and_control_characters(self):
        self.assertEqual(safe_display_filename("../../invoices/\x00report.pdf"), "report.pdf")

    def test_limits_filename_length(self):
        self.assertEqual(len(safe_display_filename("a" * 200)), 120)

    def test_empty_filename_has_fallback(self):
        self.assertEqual(safe_display_filename(""), "uploaded file")


if __name__ == "__main__":
    unittest.main()
