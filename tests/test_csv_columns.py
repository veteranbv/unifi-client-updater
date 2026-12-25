import os
import tempfile
import unittest

import forget_devices_unifi
from test_optional_columns import MAC, run


class ColumnNameTests(unittest.TestCase):
    def test_a_misspelled_column_is_refused_before_any_write(self):
        for header, known in (
            ("mac_address,name,Fixed_IP", "fixed_ip"),
            ("mac_address,name, fixed_ip", "fixed_ip"),
            ("mac_address,name,fixed-ip", "fixed_ip"),
            ("mac_address,name,fixedip", "fixed_ip"),
            ("mac_address,name,Local DNS", "local_dns"),
            ("mac_address,name,Note", "note"),
            ("MAC Address,name,note", "mac_address"),
            ("mac_address,Name,note", "name"),
        ):
            for args in ((), ("--dry-run",)):
                with self.subTest(header=header, args=args):
                    with self.assertRaisesRegex(ValueError, f"must be named '{known}'"):
                        run(f"{header}\n{MAC},new-name,192.0.2.9\n", *args)

    def test_a_column_that_is_there_twice_is_refused_before_any_write(self):
        header = "mac_address,name,fixed_ip,local_dns,note"
        row = f"{MAC},old-name,192.0.2.5,nas.example,rack 2"
        for column in header.split(","):
            for args in ((), ("--dry-run",)):
                with self.subTest(column=column, args=args):
                    # The last copy would win, and a blank one would clear the setting.
                    with self.assertRaisesRegex(ValueError, f"'{column}' is there more than once"):
                        run(f"{header},{column}\n{row},\n", *args)

    def test_other_columns_are_ignored_and_listed(self):
        for args in ((), ("--dry-run",)):
            with self.subTest(args=args):
                writes, output = run(
                    f"mac_address,name,owner,fixed_ipp,\n{MAC},old-name,alice,192.0.2.9,\n", *args
                )
                self.assertEqual(output[0], "Ignored columns: 'owner', 'fixed_ipp'")
                self.assertEqual(writes, [])

    def test_a_lookalike_next_to_the_real_column_is_only_listed(self):
        writes, output = run(f"mac_address,name,Name\n{MAC},new-name,other\n")
        self.assertEqual(output[0], "Ignored columns: 'Name'")
        self.assertEqual([body for _, _, body in writes], [{"name": "new-name"}])

    def test_known_columns_print_nothing_extra(self):
        _, output = run(
            f"mac_address,name,fixed_ip,local_dns,note\n{MAC},old-name,192.0.2.5,nas.example,rack 2\n"
        )
        self.assertEqual(output, ["Applied: created=0 updated=0 skipped=1"])


class ByteOrderMarkTests(unittest.TestCase):
    """Excel starts a file with a byte order mark when it saves it as "CSV UTF-8"."""

    def test_client_list(self):
        writes, _ = run(f"\ufeffmac_address,name\n{MAC},new-name\n")
        self.assertEqual([body for _, _, body in writes], [{"name": "new-name"}])

    def test_devices_to_forget(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "forget.csv")
            for mark in ("", "\ufeff"):
                with self.subTest(mark=bool(mark)):
                    with open(path, "w", encoding="utf-8") as handle:
                        handle.write(f"{mark}mac_address\n{MAC}\n")
                    self.assertEqual(forget_devices_unifi.load_forget_csv(path), [MAC])


if __name__ == "__main__":
    unittest.main()
