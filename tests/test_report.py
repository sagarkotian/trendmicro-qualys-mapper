import tempfile
import unittest
from pathlib import Path

from openpyxl import load_workbook

from tmq_mapper.report import export_correlation


class ReportTests(unittest.TestCase):
    def test_export_is_atomic_and_formula_safe(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "report.xlsx"
            export_correlation(
                output,
                [
                    {
                        "IP Address": "10.0.0.1",
                        "Hostname": "=1+1",
                        "Computer ID": "1",
                        "Rule ID": "7",
                    }
                ],
                [],
                [],
                False,
                False,
            )
            workbook = load_workbook(output, read_only=True, data_only=False)
            worksheet = workbook["Trend Micro Computer Rules"]
            self.assertEqual(worksheet["B2"].value, "'=1+1")
            workbook.close()
            with self.assertRaises(FileExistsError):
                export_correlation(output, [], [], [], False, False)


if __name__ == "__main__":
    unittest.main()

