import unittest

from tmq_mapper.core import mode_coverage
from tmq_mapper.report import safe_excel_value
from tmq_mapper.utils import combine_unique, parse_ip_tokens


class UtilityTests(unittest.TestCase):
    def test_invalid_ip_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "10.1.2.999"):
            parse_ip_tokens("10.1.2.999")

    def test_valid_ips_are_normalized_and_deduplicated(self) -> None:
        self.assertEqual(
            parse_ip_tokens("10.0.0.1, 10.0.0.1 2001:db8::1"),
            ["10.0.0.1", "2001:db8::1"],
        )

    def test_combiner_preserves_punctuation(self) -> None:
        self.assertEqual(
            combine_unique(["Product, Enterprise; Edition", "Second"]),
            "Product, Enterprise; Edition; Second",
        )

    def test_excel_formulas_are_escaped(self) -> None:
        self.assertEqual(safe_excel_value("=HYPERLINK('bad')"), "'=HYPERLINK('bad')")
        self.assertEqual(safe_excel_value("ordinary"), "ordinary")

    def test_mixed_mode_is_not_reported_as_fully_prevented(self) -> None:
        coverage = mode_coverage(
            [
                {"Computer ID": "1", "Mode": "Prevent"},
                {"Computer ID": "2", "Mode": "Off"},
            ]
        )
        self.assertEqual(coverage["Protection Classification"], "Partially Prevented")
        self.assertEqual(coverage["Prevent Computer Count"], 1)
        self.assertEqual(coverage["Off Computer Count"], 1)


if __name__ == "__main__":
    unittest.main()

