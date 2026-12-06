import csv
import os
import tempfile
import unittest
from pathlib import Path

from unifi import write_csv


class WriteCsvTests(unittest.TestCase):
    def test_leading_columns_come_first_and_the_rest_are_sorted(self):
        rows = [
            {"ip": "10.0.0.2", "mac": "aa", "name": "b", "extra": "1"},
            {"mac": "bb", "hostname": "x", "name": "a"},
        ]
        leading = ["mac", "name", "fixed_ip", "use_fixedip", "ip"]
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "clients.csv")
            write_csv(path, rows, leading)
            with open(path, newline="") as handle:
                reader = csv.reader(handle)
                header = next(reader)
                body = list(reader)

        self.assertEqual(header, leading + ["extra", "hostname"])
        self.assertEqual(body[0][header.index("mac")], "aa")
        self.assertEqual(body[0][header.index("extra")], "1")
        self.assertEqual(body[0][header.index("fixed_ip")], "")
        self.assertEqual(body[1][header.index("hostname")], "x")
        self.assertEqual(body[1][header.index("ip")], "")


class CsvOwnerTests(unittest.TestCase):
    def test_export_scripts_call_write_csv(self):
        root = Path(__file__).resolve().parents[1]
        hits = []
        for path in sorted(root.glob("*.py")):
            if path.name == "unifi.py":
                continue
            for lineno, line in enumerate(path.read_text().splitlines(), 1):
                if "DictWriter" in line:
                    hits.append(
                        f"{path.name}:{lineno} writes a CSV by hand. Call unifi.write_csv."
                    )
        self.assertEqual(hits, [])
