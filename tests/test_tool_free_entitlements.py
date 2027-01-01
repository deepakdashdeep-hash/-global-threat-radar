import unittest
from datetime import date
from unittest.mock import patch

from usage_limiter import (
    FREE_TOOL_KEYS,
    finish_tool_free_check,
    release_tool_free_check,
    reserve_tool_free_check,
)

SETTINGS = {
    "supabase_url": "https://example.supabase.co",
    "secret_key": "sb_secret_" + ("x" * 40),
}


class ToolFreeEntitlementTests(unittest.TestCase):
    def test_reserves_one_free_link_check(self):
        with patch(
            "usage_limiter._rpc",
            return_value={"status": "reserved", "reservation_id": "res-123"},
        ) as rpc:
            allowed, status, reservation_id = reserve_tool_free_check(
                "User@Example.com", SETTINGS, "link", date(2027, 1, 2)
            )

        self.assertTrue(allowed)
        self.assertEqual(status, "reserved")
        self.assertEqual(reservation_id, "res-123")
        rpc.assert_called_once_with(
            SETTINGS,
            "gtr_reserve_tool_free_check",
            {
                "p_user_email": "user@example.com",
                "p_tool_key": "link",
                "p_usage_date": "2027-01-02",
            },
        )

    def test_one_tool_being_used_does_not_block_another_tool(self):
        with patch("usage_limiter._rpc", return_value={"status": "reserved", "reservation_id": "msg-1"}) as rpc:
            allowed, status, reservation_id = reserve_tool_free_check(
                "user@example.com", SETTINGS, "message", date(2027, 1, 2)
            )
        self.assertTrue(allowed)
        self.assertEqual(reservation_id, "msg-1")
        self.assertEqual(rpc.call_args.args[2]["p_tool_key"], "message")

    def test_used_entitlement_is_permanent_and_blocks_repeat_check(self):
        with patch("usage_limiter._rpc", return_value={"status": "already_used"}):
            allowed, status, reservation_id = reserve_tool_free_check(
                "user@example.com", SETTINGS, "file"
            )
        self.assertFalse(allowed)
        self.assertEqual(status, "already_used")
        self.assertIsNone(reservation_id)

    def test_in_progress_check_is_not_double_started(self):
        with patch("usage_limiter._rpc", return_value={"status": "in_progress"}):
            allowed, status, reservation_id = reserve_tool_free_check(
                "user@example.com", SETTINGS, "advanced_ioc"
            )
        self.assertFalse(allowed)
        self.assertEqual(status, "in_progress")
        self.assertIsNone(reservation_id)

    def test_invalid_tool_key_is_rejected_without_rpc(self):
        with patch("usage_limiter._rpc") as rpc:
            allowed, status, reservation_id = reserve_tool_free_check(
                "user@example.com", SETTINGS, "scam_news"
            )
        self.assertFalse(allowed)
        self.assertEqual(status, "invalid_tool")
        self.assertIsNone(reservation_id)
        rpc.assert_not_called()

    def test_invalid_email_is_rejected_without_rpc(self):
        with patch("usage_limiter._rpc") as rpc:
            allowed, status, reservation_id = reserve_tool_free_check(
                "not-an-email", SETTINGS, "link"
            )
        self.assertFalse(allowed)
        self.assertEqual(status, "invalid_user")
        self.assertIsNone(reservation_id)
        rpc.assert_not_called()

    def test_database_failure_fails_closed(self):
        with patch("usage_limiter._rpc", side_effect=RuntimeError("database unavailable")):
            allowed, status, reservation_id = reserve_tool_free_check(
                "user@example.com", SETTINGS, "link"
            )
        self.assertFalse(allowed)
        self.assertEqual(status, "unavailable")
        self.assertIsNone(reservation_id)

    def test_finish_marks_the_reserved_tool_as_used(self):
        with patch("usage_limiter._rpc", return_value=True) as rpc:
            result = finish_tool_free_check(
                "User@Example.com", SETTINGS, "message", "res-456"
            )
        self.assertTrue(result)
        rpc.assert_called_once_with(
            SETTINGS,
            "gtr_finish_tool_free_check",
            {
                "p_user_email": "user@example.com",
                "p_tool_key": "message",
                "p_reservation_id": "res-456",
            },
        )

    def test_release_returns_incomplete_tool_check_to_available(self):
        with patch("usage_limiter._rpc", return_value=True) as rpc:
            result = release_tool_free_check(
                "User@Example.com", SETTINGS, "file", "res-789"
            )
        self.assertTrue(result)
        rpc.assert_called_once_with(
            SETTINGS,
            "gtr_release_tool_free_check",
            {
                "p_user_email": "user@example.com",
                "p_tool_key": "file",
                "p_reservation_id": "res-789",
            },
        )

    def test_only_customer_tools_have_free_entitlements(self):
        self.assertEqual(FREE_TOOL_KEYS, {"link", "message", "file", "advanced_ioc"})


if __name__ == "__main__":
    unittest.main()
