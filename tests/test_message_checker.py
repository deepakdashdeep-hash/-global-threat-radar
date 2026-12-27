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

    def test_does_not_claim_clean_message_is_safe(self):
        result = analyse_message("Your appointment is confirmed for Tuesday.")
        self.assertEqual(result["level"], "No common warning signs spotted")
        self.assertIn("does not prove", result["summary"])

    def test_message_length_limit(self):
        with self.assertRaises(ValueError):
            analyse_message("x" * 12001)


if __name__ == "__main__":
    unittest.main()
