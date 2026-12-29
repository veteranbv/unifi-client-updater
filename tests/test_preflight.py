import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import forget_devices_unifi
import update_clients

MAC = "02:00:00:00:00:01"


class PreflightTests(unittest.TestCase):
    def test_wrong_width_stops_before_connect(self):
        for script in (update_clients, forget_devices_unifi):
            for suffix, reason in (("", "too few"), (",,,,", "extra")):
                with self.subTest(script=script, suffix=suffix), tempfile.TemporaryDirectory() as d:
                    path = Path(d) / "clients.csv"
                    path.write_text(
                        "mac_address,name,fixed_ip,local_dns,note\n"
                        "020000000002,first,,,\n"
                        f"{MAC},second{suffix}\n",
                        encoding="utf-8",
                    )
                    with patch.object(script, "connect") as connect:
                        with self.assertRaisesRegex(ValueError, f"Row 2: .*{reason}"):
                            script.main(["--csv", str(path)])
                        connect.assert_not_called()

    def test_invalid_id_stops_planning(self):
        specs = update_clients.parse_client_rows([{"mac_address": MAC, "name": "new"}])
        for value in ("../cmd/stamgr", "a/b", "a\\b", "..", "%2f", " x", "x\n", "x?", 5):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "_id"):
                update_clients.plan_client_updates(specs, [{"mac": MAC, "_id": value}])

    def test_invalid_id_stops_direct_put(self):
        controller = Mock()
        action = update_clients.ClientAction("update", MAC, "../cmd/stamgr", {})
        with self.assertRaisesRegex(ValueError, "_id"):
            update_clients.apply_client_plan(controller, [action])
        controller.network_api.assert_not_called()
        controller.put.assert_not_called()
