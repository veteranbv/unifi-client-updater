import contextlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import requests

import unifi
import update_clients
from test_refused_requests import MAC_1, answer, controller_answering, ok


class SettingsTests(unittest.TestCase):
    def test_every_missing_setting_is_named(self):
        settings = {"UDM_URL": "https://192.0.2.10", "UDM_SITE": " ", "CSRF_TOKEN": ""}
        with (
            mock.patch.object(unifi, "load_dotenv"),
            mock.patch.dict(os.environ, settings, clear=True),
            self.assertRaisesRegex(
                ValueError, "^Missing environment variables: UDM_SITE, CSRF_TOKEN, SESSION_COOKIE$"
            ),
        ):
            unifi.connect()


class RetryTests(unittest.TestCase):
    def test_each_new_try_waits_longer(self):
        for failure in (answer(b"", 503), requests.ConnectionError()):
            with self.subTest(failure=failure):
                controller = controller_answering(failure, failure, ok())
                pauses = []
                controller._sleep_fn = pauses.append
                self.assertEqual(controller.get("https://192.0.2.10/x").status_code, 200)
                self.assertEqual(pauses, [0.25, 0.5])


class WriteCsvTests(unittest.TestCase):
    def test_a_failed_write_keeps_the_old_file_and_leaves_no_other(self):
        for step in ("csv.DictWriter.writerows", "os.fsync", "os.replace"):
            with self.subTest(step=step), tempfile.TemporaryDirectory() as directory:
                path = Path(directory, "clients.csv")
                path.write_text("old")
                with (
                    mock.patch(f"unifi.{step}", side_effect=OSError("disk full")),
                    self.assertRaisesRegex(OSError, "disk full"),
                ):
                    unifi.write_csv(path, [{"mac": MAC_1}], ["mac"])
                self.assertEqual(os.listdir(directory), ["clients.csv"])
                self.assertEqual(path.read_text(), "old")


class ClientFileTests(unittest.TestCase):
    def test_a_bad_file_is_refused_before_connecting(self):
        for text, message in (
            ("", "empty or missing a header row"),
            ("note\nx\n", "Missing required CSV columns: mac_address, name"),
            (f"mac_address,name\n{MAC_1},one,two\n", "Row 1: contains unexpected extra columns"),
        ):
            with self.subTest(text=text), tempfile.TemporaryDirectory() as directory:
                path = Path(directory, "clients.csv")
                path.write_text(text)
                with (
                    mock.patch.object(update_clients, "connect") as connect,
                    contextlib.redirect_stdout(None),
                    self.assertRaisesRegex(ValueError, message),
                ):
                    update_clients.main(["--csv", str(path)])
                connect.assert_not_called()


if __name__ == "__main__":
    unittest.main()
