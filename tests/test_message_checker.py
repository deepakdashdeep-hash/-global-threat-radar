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

    def test_clean_message_is_still_unverified_when_sender_metadata_is_missing(self):
        result = analyse_message("Your appointment is confirmed for Tuesday.")
        self.assertEqual(result["level"], "Unverified — sender not authenticated")
        self.assertEqual(result["authenticity"]["status"], "NOT AUTHENTICATED")
        self.assertFalse(result["authenticity"]["sender_details_supplied"])
        self.assertIn("not authenticated", result["summary"].lower())
        self.assertIn("prove that a message without content warnings is safe", result["report"]["detection_limitations"].lower())

    def test_claimed_company_name_does_not_authenticate_sender(self):
        result = analyse_message(
            "Dear customer, your account has been updated. Thank you for choosing City Online Services."
        )
        self.assertEqual(result["authenticity"]["status"], "NOT AUTHENTICATED")
        self.assertIn("NOT AUTHENTICATED", result["report"]["origin_status"])

    def test_sender_details_supplied_as_text_are_not_treated_as_verified(self):
        result = analyse_message(
            "Your appointment is confirmed for Tuesday.",
            sender_details="CITYONLINE",
            source_type="SMS",
        )
        self.assertEqual(result["authenticity"]["status"], "NOT AUTHENTICATED")
        self.assertTrue(result["authenticity"]["sender_details_supplied"])
        self.assertIn("not independently checked", result["authenticity"]["basis"])
        self.assertEqual(result["authenticity"]["source_type"], "SMS")

    def test_message_length_limit(self):
        with self.assertRaises(ValueError):
            analyse_message("x" * 12001)


    def test_detects_account_renewal_charge_with_bare_claim_link(self):
        message = (
            "Dear A/C9860760987 your account has been renewed successfully "
            "Rs3257 Claim ln.run/s2D4R#xj0i8Z. Thank you for choosing City Online Services"
        )
        result = analyse_message(message)
        names = {x["signal"] for x in result["signals"]}
        self.assertEqual(result["level"], "High caution")
        self.assertIn("Unexpected charge or renewal with a claim/refund link", names)
        self.assertIn("Financial or account action directed through a link", names)
        self.assertTrue(any(url.startswith("ln.run/") for url in result["links"]))
        self.assertIn("Account / payment / renewal message", result["report"]["message_type"])
        self.assertEqual(result["report"]["financial_values"][0]["display"], "₹3,257.00")
        self.assertIn("Do not click", " ".join(result["next_steps"]))

    def test_detects_digital_arrest_impersonation(self):
        result = analyse_message(
            "This is a digital arrest notice from police. Do not disconnect the video call. "
            "Transfer money to settle the case immediately."
        )
        names = {x["signal"] for x in result["signals"]}
        self.assertEqual(result["level"], "High caution")
        self.assertIn("Digital-arrest or law-enforcement impersonation", names)

    def test_detects_job_task_deposit_scam_pattern(self):
        result = analyse_message(
            "Work from home task job: earn daily commission. Pay a registration fee "
            "and recharge your task wallet to unlock withdrawal."
        )
        names = {x["signal"] for x in result["signals"]}
        self.assertEqual(result["level"], "High caution")
        self.assertIn("Job or task offer with an upfront-payment pattern", names)

    def test_detects_upi_collect_or_qr_receiving_money_trap(self):
        result = analyse_message(
            "Scan the QR to receive your refund and approve the UPI collect request."
        )
        names = {x["signal"] for x in result["signals"]}
        self.assertEqual(result["level"], "High caution")
        self.assertIn("UPI collect request or QR-based payment instruction", names)

    def test_detects_courier_customs_fee_pattern(self):
        result = analyse_message(
            "Your parcel is held at customs. Pay the clearance duty to arrange redelivery: "
            "https://delivery-example.test/track"
        )
        names = {x["signal"] for x in result["signals"]}
        self.assertIn("Courier, parcel or customs-fee request", names)
        self.assertTrue(result["links"])

    def test_detects_extortion_threat(self):
        result = analyse_message(
            "Pay now or I will leak your private photos and publish your videos."
        )
        names = {x["signal"] for x in result["signals"]}
        self.assertEqual(result["level"], "High caution")
        self.assertIn("Extortion or sextortion threat", names)

    def test_detects_loan_advance_fee_pattern(self):
        result = analyse_message(
            "Your instant loan is approved. Pay the processing fee before the amount is released."
        )
        names = {x["signal"] for x in result["signals"]}
        self.assertIn("Loan offer with an advance-fee pattern", names)

    def test_detects_utility_disconnection_payment_pressure(self):
        result = analyse_message(
            "Electricity supply will be disconnected today because your bill is overdue. Pay immediately."
        )
        names = {x["signal"] for x in result["signals"]}
        self.assertIn("Utility disconnection or penalty threat", names)

    def test_ordinary_renewal_notice_without_link_or_action_is_not_high_caution(self):
        result = analyse_message(
            "Your account has been renewed successfully for Rs 3257. Thank you."
        )
        self.assertNotEqual(result["level"], "High caution")


if __name__ == "__main__":
    unittest.main()
