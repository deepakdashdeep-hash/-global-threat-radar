import unittest
from unittest.mock import Mock, patch

from international_payment_requests import (
    InternationalPaymentRequestError,
    submit_payment_request,
    get_latest_user_request,
    list_payment_requests,
    update_payment_request_status,
)


SETTINGS = {
    "rate_limit": {
        "supabase_url": "https://example.supabase.co",
        "secret_key": "sb_secret_" + ("x" * 40),
    }
}


class InternationalPaymentRequestTests(unittest.TestCase):

    def test_public_anon_key_is_rejected_before_database_request(self):
        import base64
        def encode(value):
            return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")
        anon_key = encode(b'{}') + "." + encode(b'{"role":"anon"}') + ".signature"
        settings = {
            "rate_limit": {
                "supabase_url": "https://example.supabase.co",
                "secret_key": anon_key,
            }
        }
        with patch("international_payment_requests.requests.request") as request:
            with self.assertRaises(InternationalPaymentRequestError):
                get_latest_user_request(settings, "user@example.com")
        request.assert_not_called()

    def test_submit_valid_request_creates_row(self):
        existing = Mock()
        existing.ok = True
        existing.status_code = 200
        existing.content = b"[]"
        existing.json.return_value = []
        created = Mock()
        created.ok = True
        created.status_code = 201
        created.content = b'[{"id":"00000000-0000-0000-0000-000000000001","status":"new"}]'
        created.json.return_value = [{"id": "00000000-0000-0000-0000-000000000001", "status": "new"}]
        with patch("international_payment_requests.requests.request", side_effect=[existing, created]) as request:
            result = submit_payment_request(SETTINGS, "User@Example.com", "United Kingdom", "personal")
        self.assertEqual(result["status"], "new")
        self.assertFalse(result["already_pending"])
        self.assertEqual(request.call_count, 2)
        self.assertEqual(request.call_args_list[1].kwargs["json"]["user_email"], "user@example.com")

    def test_duplicate_pending_request_is_not_inserted_twice(self):
        existing = Mock()
        existing.ok = True
        existing.status_code = 200
        existing.content = b'[{"id":"00000000-0000-0000-0000-000000000001","status":"new"}]'
        existing.json.return_value = [{"id": "00000000-0000-0000-0000-000000000001", "status": "new"}]
        with patch("international_payment_requests.requests.request", return_value=existing) as request:
            result = submit_payment_request(SETTINGS, "user@example.com", "United States", "business")
        self.assertTrue(result["already_pending"])
        request.assert_called_once()

    def test_missing_country_is_rejected(self):
        with self.assertRaises(InternationalPaymentRequestError):
            submit_payment_request(SETTINGS, "user@example.com", "", "personal")

    def test_invalid_plan_is_rejected(self):
        with self.assertRaises(InternationalPaymentRequestError):
            submit_payment_request(SETTINGS, "user@example.com", "India", "enterprise")

    def test_latest_user_request_uses_signed_in_email(self):
        response = Mock()
        response.ok = True
        response.status_code = 200
        response.content = b'[{"id":"abc","status":"new"}]'
        response.json.return_value = [{"id": "abc", "status": "new"}]
        with patch("international_payment_requests.requests.request", return_value=response) as request:
            result = get_latest_user_request(SETTINGS, "User@Example.com")
        self.assertEqual(result["status"], "new")
        self.assertEqual(request.call_args.kwargs["params"]["user_email"], "eq.user@example.com")

    def test_list_requests_is_limited(self):
        response = Mock()
        response.ok = True
        response.status_code = 200
        response.content = b"[]"
        response.json.return_value = []
        with patch("international_payment_requests.requests.request", return_value=response) as request:
            list_payment_requests(SETTINGS, 1000)
        self.assertEqual(request.call_args.kwargs["params"]["limit"], "100")

    def test_status_update_rejects_invalid_status(self):
        with self.assertRaises(InternationalPaymentRequestError):
            update_payment_request_status(SETTINGS, "00000000-0000-0000-0000-000000000001", "activate")

    def test_status_update_sends_allowed_status(self):
        response = Mock()
        response.ok = True
        response.status_code = 200
        response.content = b'[{"id":"00000000-0000-0000-0000-000000000001"}]'
        response.json.return_value = [{"id": "00000000-0000-0000-0000-000000000001"}]
        with patch("international_payment_requests.requests.request", return_value=response):
            ok = update_payment_request_status(SETTINGS, "00000000-0000-0000-0000-000000000001", "payment_details_sent")
        self.assertTrue(ok)


if __name__ == "__main__":
    unittest.main()
