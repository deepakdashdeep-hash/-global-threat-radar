import base64
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from payment_gateway import (
    PaymentGatewayError, _supabase_request,
    create_exposure_payment_link,
    verify_exposure_payment_link,
)


SETTINGS = {
    "razorpay": {"key_id": "rzp_test_id", "key_secret": "rzp_test_secret"},
    "rate_limit": {"supabase_url": "https://example.supabase.co", "secret_key": "sb_secret_test"},
}
EMAIL = "user@example.com"
LINK_ID = "plink_test_123"
REFERENCE = "gtrxp_" + ("a" * 24)


class ExposurePaymentTests(unittest.TestCase):
    def test_supabase_admin_client_rejects_public_anon_jwt(self):
        def encode(value):
            return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")
        header = encode(b'{"alg":"HS256","typ":"JWT"}')
        payload = encode(b'{"role":"anon"}')
        anon_key = header + "." + payload + ".signature"
        settings = {
            "rate_limit": {
                "supabase_url": "https://example.supabase.co",
                "secret_key": anon_key,
            }
        }
        with patch("payment_gateway.requests.request") as request:
            with self.assertRaises(PaymentGatewayError):
                _supabase_request(settings, "GET", "gtr_exposure_payments")
        request.assert_not_called()

    def test_create_single_report_link_uses_fixed_amount_and_saves_owner_record(self):
        remote = {
            "id": LINK_ID,
            "short_url": "https://rzp.io/i/test",
            "reference_id": REFERENCE,
            "amount": 5900,
            "currency": "INR",
            "status": "created",
        }
        with patch("payment_gateway.uuid4", return_value=SimpleNamespace(hex="a" * 32)), \
             patch("payment_gateway._razorpay_request", return_value=remote) as razorpay, \
             patch("payment_gateway._supabase_request") as supabase:
            result = create_exposure_payment_link(SETTINGS, EMAIL, "single")

        self.assertEqual(result["credits"], 1)
        self.assertEqual(result["display_price"], "₹59")
        payload = razorpay.call_args.args[3]
        self.assertEqual(payload["amount"], 5900)
        self.assertEqual(payload["currency"], "INR")
        self.assertFalse(payload["accept_partial"])
        self.assertEqual(payload["notes"]["gtr_user_email"], EMAIL)
        self.assertEqual(payload["notes"]["gtr_product"], "personal_data_exposure")
        self.assertEqual(supabase.call_args.args[2], "gtr_exposure_payments")
        self.assertEqual(supabase.call_args.kwargs["payload"]["credit_quantity"], 1)

    def test_create_three_report_pack_has_fixed_amount_and_quantity(self):
        remote = {
            "id": LINK_ID,
            "short_url": "https://rzp.io/i/test",
            "reference_id": REFERENCE,
            "amount": 14900,
            "currency": "INR",
            "status": "created",
        }
        with patch("payment_gateway.uuid4", return_value=SimpleNamespace(hex="a" * 32)), \
             patch("payment_gateway._razorpay_request", return_value=remote) as razorpay, \
             patch("payment_gateway._supabase_request") as supabase:
            result = create_exposure_payment_link(SETTINGS, EMAIL, "triple")

        self.assertEqual(result["credits"], 3)
        self.assertEqual(result["display_price"], "₹149")
        self.assertEqual(razorpay.call_args.args[3]["amount"], 14900)
        self.assertEqual(supabase.call_args.kwargs["payload"]["credit_quantity"], 3)

    def test_invalid_pack_is_rejected_before_payment_link_creation(self):
        with patch("payment_gateway._razorpay_request") as razorpay:
            with self.assertRaises(PaymentGatewayError):
                create_exposure_payment_link(SETTINGS, EMAIL, "ten")
        razorpay.assert_not_called()

    def test_paid_link_is_verified_against_razorpay_before_credit_rpc(self):
        row = {
            "payment_link_id": LINK_ID,
            "reference_id": REFERENCE,
            "user_email": EMAIL,
            "pack_key": "single",
            "credit_quantity": 1,
            "amount_paise": 5900,
            "status": "created",
            "short_url": "https://rzp.io/i/test",
        }
        remote = {
            "id": LINK_ID,
            "reference_id": REFERENCE,
            "amount": 5900,
            "amount_paid": 5900,
            "currency": "INR",
            "status": "paid",
            "notes": {
                "gtr_user_email": EMAIL,
                "gtr_product": "personal_data_exposure",
                "gtr_pack_key": "single",
            },
        }
        with patch("payment_gateway._supabase_request", side_effect=[ [row], {"status":"credited","credits_added":1,"available_credits":1} ]) as supabase, \
             patch("payment_gateway._razorpay_request", return_value=remote) as razorpay:
            result = verify_exposure_payment_link(SETTINGS, EMAIL, LINK_ID)

        self.assertTrue(result["credited"])
        self.assertEqual(result["credits"], 1)
        self.assertEqual(result["balance"], 1)
        self.assertEqual(razorpay.call_args.args[2], f"/payment_links/{LINK_ID}")
        self.assertEqual(supabase.call_args_list[1].args[2], "rpc/gtr_apply_exposure_payment")

    def test_unpaid_link_does_not_add_credits(self):
        row = {
            "payment_link_id": LINK_ID,
            "reference_id": REFERENCE,
            "user_email": EMAIL,
            "pack_key": "triple",
            "credit_quantity": 3,
            "amount_paise": 14900,
            "status": "created",
            "short_url": "https://rzp.io/i/test",
        }
        remote = {
            "id": LINK_ID,
            "reference_id": REFERENCE,
            "amount": 14900,
            "amount_paid": 0,
            "currency": "INR",
            "status": "created",
            "notes": {
                "gtr_user_email": EMAIL,
                "gtr_product": "personal_data_exposure",
                "gtr_pack_key": "triple",
            },
        }
        with patch("payment_gateway._supabase_request", return_value=[row]) as supabase, \
             patch("payment_gateway._razorpay_request", return_value=remote):
            result = verify_exposure_payment_link(SETTINGS, EMAIL, LINK_ID)
        self.assertFalse(result["credited"])
        self.assertEqual(result["credits"], 0)
        supabase.assert_called_once()

    def test_wrong_amount_from_payment_provider_is_rejected(self):
        row = {
            "payment_link_id": LINK_ID,
            "reference_id": REFERENCE,
            "user_email": EMAIL,
            "pack_key": "single",
            "credit_quantity": 1,
            "amount_paise": 5900,
            "status": "created",
        }
        remote = {
            "id": LINK_ID,
            "reference_id": REFERENCE,
            "amount": 5900,
            "amount_paid": 5800,
            "currency": "INR",
            "status": "paid",
            "notes": {
                "gtr_user_email": EMAIL,
                "gtr_product": "personal_data_exposure",
                "gtr_pack_key": "single",
            },
        }
        with patch("payment_gateway._supabase_request", return_value=[row]) as supabase, \
             patch("payment_gateway._razorpay_request", return_value=remote):
            result = verify_exposure_payment_link(SETTINGS, EMAIL, LINK_ID)
        self.assertFalse(result["credited"])
        supabase.assert_called_once()

    def test_payment_link_must_belong_to_signed_in_email(self):
        with patch("payment_gateway._supabase_request", return_value=[]), \
             patch("payment_gateway._razorpay_request") as razorpay:
            with self.assertRaises(PaymentGatewayError):
                verify_exposure_payment_link(SETTINGS, "other@example.com", LINK_ID)
        razorpay.assert_not_called()


if __name__ == "__main__":
    unittest.main()
