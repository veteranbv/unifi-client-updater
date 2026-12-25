import contextlib
import io
import os
import tempfile
import unittest
from unittest import mock

import forget_devices_unifi
from test_refused_requests import MAC_1, MAC_2, answer, controller_answering, ok

FORGET_URL = "https://192.0.2.10/proxy/network/api/s/default/cmd/stamgr"
BOTH = f"mac_address\n{MAC_1}\n{MAC_2.replace(':', '-')}\n"


def run(csv_text, *answers, args=(), secrets=()):
    """Run the script and return its requests, its output lines and its exit code."""
    controller = controller_answering(*answers, secrets=secrets)
    requests = controller.session.request
    output, code = io.StringIO(), 0
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "forget.csv")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(csv_text)
        with (
            mock.patch.object(forget_devices_unifi, "connect", return_value=controller) as connect,
            contextlib.redirect_stdout(output),
        ):
            try:
                forget_devices_unifi.main(["--csv", path, *args])
            except SystemExit as stop:
                code = stop.code
            except ValueError:
                connect.assert_not_called()
                raise
    assert controller.closed
    calls = [(*call.args, call.kwargs.get("json")) for call in requests.call_args_list]
    return calls, output.getvalue().splitlines(), code


def forget(mac):
    return ("POST", FORGET_URL, {"cmd": "forget-sta", "macs": [mac]})


class ForgetScriptTests(unittest.TestCase):
    def test_each_device_gets_its_own_request(self):
        calls, output, code = run(BOTH, ok(), ok())
        self.assertEqual(calls, [forget(MAC_1), forget(MAC_2)])
        self.assertEqual(
            output, [f"Device {mac} successfully forgotten." for mac in (MAC_1, MAC_2)]
        )
        self.assertEqual(code, 0)

    def test_a_dry_run_sends_nothing(self):
        calls, output, code = run(BOTH, args=["--dry-run"])
        self.assertEqual(calls, [])
        self.assertEqual(
            output, [f"[dry-run] Would forget device {mac}." for mac in (MAC_1, MAC_2)]
        )
        self.assertEqual(code, 0)

    def test_a_failure_is_reported_and_the_others_are_still_forgotten(self):
        # 202 means accepted, which does not say that the device is gone.
        for status in (202, 400, 404, 500):
            with self.subTest(status=status):
                failed = answer(b"no: example-secret-value", status)
                calls, output, code = run(BOTH, failed, ok(), secrets=("example-secret-value",))
                self.assertEqual(calls, [forget(MAC_1), forget(MAC_2)])
                self.assertEqual(
                    output,
                    [
                        f"Error forgetting device {MAC_1} (HTTP {status}): no: [REDACTED]",
                        f"Device {MAC_2} successfully forgotten.",
                    ],
                )
                self.assertEqual(code, 1)

    def test_a_bad_file_is_refused_before_connecting(self):
        for text, message in (
            ("", "empty or missing a header row"),
            (f"mac_address,mac_address\n{MAC_1},{MAC_2}\n", "'mac_address' is there more than once"),
            (f"mac\n{MAC_1}\n", "Missing required CSV column: mac_address"),
            (f"mac_address\n{MAC_1}\nprinter\n", "Row 2: Invalid MAC address: 'printer'"),
        ):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, message):
                run(text)


if __name__ == "__main__":
    unittest.main()
