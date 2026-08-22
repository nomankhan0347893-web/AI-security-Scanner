import unittest
from app.tools.triage_tools import calculate_cvss_v3_from_metrics

class TestCVSSCalculation(unittest.TestCase):
    
    def test_cvss_critical(self):
        # CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H -> Base Score: 9.8 (Critical)
        metrics = {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "H"}
        res = calculate_cvss_v3_from_metrics(metrics)
        self.assertEqual(res["severity"], "Critical")
        self.assertEqual(res["cvss_score"], 9.8)
        self.assertEqual(res["vector_string"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")

    def test_cvss_high(self):
        # CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N -> Base Score: 7.5 (High)
        metrics = {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "N", "A": "N"}
        res = calculate_cvss_v3_from_metrics(metrics)
        self.assertEqual(res["severity"], "High")
        self.assertEqual(res["cvss_score"], 7.5)

    def test_cvss_medium(self):
        # CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N -> Base Score: 5.3 (Medium)
        metrics = {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "L", "I": "N", "A": "N"}
        res = calculate_cvss_v3_from_metrics(metrics)
        self.assertEqual(res["severity"], "Medium")
        self.assertEqual(res["cvss_score"], 5.3)

    def test_cvss_low(self):
        # CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N -> Base Score: 1.6 (Low)
        metrics = {"AV": "P", "AC": "H", "PR": "H", "UI": "R", "S": "U", "C": "L", "I": "N", "A": "N"}
        res = calculate_cvss_v3_from_metrics(metrics)
        self.assertEqual(res["severity"], "Low")
        self.assertTrue(0.0 < res["cvss_score"] <= 3.9)

    def test_cvss_scope_changed(self):
        # Scope Changed (S:C)
        metrics = {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "L", "I": "L", "A": "N"}
        res = calculate_cvss_v3_from_metrics(metrics)
        self.assertIn("S:C", res["vector_string"])

    def test_invalid_cvss_metrics(self):
        # Invalid Attack Vector (AV:Z)
        metrics = {"AV": "Z", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "N", "I": "N", "A": "N"}
        with self.assertRaises(ValueError):
            calculate_cvss_v3_from_metrics(metrics)

if __name__ == "__main__":
    unittest.main()
