import tempfile
import unittest
from pathlib import Path
from main import parse_log_file, export_csv


class SecureLogTests(unittest.TestCase):
    def test_counts_events(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "test.log"
            path.write_text("192.168.1.10 FAILED admin\n192.168.1.10 SUCCESS admin\n192.168.1.10 FAILED admin\n")
            result = parse_log_file(path)
            self.assertEqual(result.failed_counts["192.168.1.10"], 2)
            self.assertEqual(result.successful_counts["192.168.1.10"], 1)
            self.assertEqual(result.total_events, 3)

    def test_skips_invalid_records(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "test.log"
            path.write_text("not-an-ip FAILED admin\n192.168.1.10 UNKNOWN admin\n192.168.1.11 FAILED admin\n")
            result = parse_log_file(path)
            self.assertEqual(result.malformed_lines, 2)
            self.assertEqual(result.total_events, 1)

    def test_csv_export(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "test.log"
            output = Path(folder) / "report.csv"
            path.write_text("192.168.1.10 FAILED admin\n192.168.1.10 FAILED admin\n")
            result = parse_log_file(path)
            export_csv(result, 2, output)
            self.assertIn("SUSPICIOUS", output.read_text())


if __name__ == "__main__":
    unittest.main()
