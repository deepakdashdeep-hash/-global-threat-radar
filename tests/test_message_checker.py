import unittest

from message_checker import analyse_message


class MessageCheckerTests(unittest.TestCase):
    def test_detects_otp_and_pin_requests(self):
        result = analyse_message("Your bank account will be blocked. Share your OTP and UPI PIN immediately.")
        self.assertEqual(result["level"], "High caution")
        self.assertTrue(any(x["signal"] == "Sensitive information request" for x in result["signals"]))

    def test_detects_shortened_links_and_urgency(self):
        result = analyse_message("Urgent! Click here now https://bit.ly/example123")
        names = {x["signal"] for x in result["signals"]}
        self.assertIn("Urgent pressure", names)
        self.assertIn("Shortened web link", names)
        self.assertTrue(result["links"])

    def test_detects_bare_shortened_link(self):
        result = analyse_message("Please review this link: bit.ly/example123")
        self.assertIn("bit.ly/example123", result["links"])
        self.assertIn("Shortened web link", {x["signal"] for x in result["signals"]})

    def test_detects_unexpected_ledger_credit_withdrawal_lure(self):
        message = (
            "A/C 1234567890 credited Rs.3,350.00 Ledger Balance Rs.9,029.00 "
            "can withdraw Rs.8,787.00. Claim: bit.ly/example123 ArhamShares"
        )
        result = analyse_message(message)
        names = {x["signal"] for x in result["signals"]}
        self.assertIn("Unexpected credit / ledger withdrawal claim", names)
        self.assertIn("Shortened web link", names)
        self.assertEqual(result["level"], "High caution")
        self.assertIn("bit.ly/example123", result["links"])
        self.assertIn("official app", result["summary"])

    def test_detects_carrier_spam_warning_label(self):
        result = analyse_message("Airtel Warning: SPAM | Account message")
        self.assertIn("Message marked SPAM by carrier", {x["signal"] for x in result["signals"]})

    def test_ordinary_credit_sms_without_withdrawal_lure_is_not_flagged_as_financial_lure(self):
        result = analyse_message("Your account has been credited with Rs. 3,350.00. Available balance Rs. 9,029.00.")
        self.assertNotIn("Unexpected credit / ledger withdrawal claim", {x["signal"] for x in result["signals"]})

    def test_message_report_extracts_financial_details_and_masks_account(self):
        message = (
            "Airtel Warning: SPAM | Dear CFPosition A/C9860760987, "
            "credited Rs.3,350.00 Ledger Balance Rs.9,029 .00 "
            "can withdraw Rs.8,787.00. Claim: bit.ly/4CAjtxL "
            "INRLedBillMrgSurplusArhamShares"
        )
        report = analyse_message(message)["report"]
        self.assertEqual(report["message_type"], "Brokerage / trading-account ledger or margin notification (inferred)")
        self.assertEqual(report["masked_account_reference"], "••••0987")
        self.assertEqual([x["label"] for x in report["financial_values"]], [
            "Claimed credit", "Stated ledger balance", "Stated withdrawable amount"
        ])
        self.assertEqual([x["display"] for x in report["financial_values"]], [
            "₹3,350.00", "₹9,029.00", "₹8,787.00"
        ])
        self.assertEqual(report["named_entities"][0]["name"], "Arham Shares")
        self.assertIn("not verified", report["named_entities"][0]["status"])
        self.assertIn("sender ID", report["verification_gaps"][0])

    def test_does_not_claim_clean_message_is_safe(self):
        result = analyse_message("Your appointment is confirmed for Tuesday.")
        self.assertEqual(result["level"], "No common warning signs spotted")
        self.assertIn("does not prove", result["summary"])

    def test_message_length_limit(self):
        with self.assertRaises(ValueError):
            analyse_message("x" * 12001)


if __name__ == "__main__":
    unittest.main()
