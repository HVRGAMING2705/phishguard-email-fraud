import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
import detector


class DetectorTests(unittest.TestCase):
    def test_phishing_email_scores_high(self):
        result = detector.analyse_email(
            "Urgent: account suspended",
            "HDFC Bank <hdfc-kyc-alert@gmail.com>",
            "Dear Customer, verify now within 24 hours. Enter your password "
            "and OTP here: http://hdfc-secure-verify.xyz/login")
        self.assertGreaterEqual(result["score"], 65)
        self.assertEqual(result["verdict"], "Likely phishing")

    def test_genuine_email_scores_low(self):
        result = detector.analyse_email(
            "Semester timetable",
            "Department Office <office@university.edu.in>",
            "Hello everyone, the timetable is on the student portal. "
            "Labs run as scheduled this week.")
        self.assertLess(result["score"], 18)

    def test_suspicious_url(self):
        result = detector.analyse_url("http://paypal-secure-login.xyz/verify")
        self.assertGreaterEqual(result["score"], 40)

    def test_clean_url(self):
        result = detector.analyse_url("https://www.google.com")
        self.assertLess(result["score"], 18)

    def test_brand_impersonation_sender(self):
        result = detector.analyse_sender("Microsoft Support <microsoft-security@outlook.com>")
        self.assertGreaterEqual(result["score"], 30)


if __name__ == "__main__":
    unittest.main()
