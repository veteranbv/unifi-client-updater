import contextlib
import io
import os
import tempfile
import unittest
from unittest import mock

import update_clients

MAC = "02:00:00:00:00:01"


def existing_client():
    return {
        "_id": "id-1",
        "mac": MAC,
        "name": "old-name",
        "use_fixedip": True,
        "fixed_ip": "192.0.2.5",
        "local_dns_record_enabled": True,
        "local_dns_record": "nas.example",
        "noted": True,
        "note": "rack 2",
    }


class FakeResponse:
    def __init__(self, data):
        self.data = data

    def raise_for_status(self):
        return None

    def json(self):
        return {"data": self.data}


class FakeController:
    def __init__(self, clients):
        self.clients = clients
        self.writes = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def network_api(self, suffix):
        return suffix

    def get(self, url, **kwargs):
        return FakeResponse(self.clients)

    def put(self, url, json):
        self.writes.append(("PUT", url, json))
        return FakeResponse([])

    def post(self, url, json):
        self.writes.append(("POST", url, json))
        return FakeResponse([])


def run(csv_text, *args, clients=None):
    controller = FakeController([existing_client()] if clients is None else clients)
    output = io.StringIO()
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "clients.csv")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(csv_text)
        with (
            mock.patch.object(update_clients, "connect", lambda: controller),
            contextlib.redirect_stdout(output),
        ):
            update_clients.main(["--csv", path, *args])
    return controller.writes, output.getvalue().splitlines()


class MissingColumnTests(unittest.TestCase):
    def test_rename_sends_only_the_name(self):
        writes, _ = run(f"mac_address,name\n{MAC},new-name\n")
        self.assertEqual(writes, [("PUT", "rest/user/id-1", {"name": "new-name"})])

    def test_unchanged_name_writes_nothing(self):
        writes, lines = run(f"mac_address,name\n{MAC},old-name\n")
        self.assertEqual(writes, [])
        self.assertEqual(lines, ["Applied: created=0 updated=0 skipped=1"])

    def test_each_column_is_kept_on_its_own(self):
        cleared = {
            "fixed_ip": {"use_fixedip": False, "fixed_ip": ""},
            "local_dns": {"local_dns_record_enabled": False, "local_dns_record": ""},
            "note": {"noted": False, "note": ""},
        }
        for column, fields in cleared.items():
            with self.subTest(column=column):
                writes, _ = run(f"mac_address,name,{column}\n{MAC},old-name,\n")
                self.assertEqual(
                    writes, [("PUT", "rest/user/id-1", {"name": "old-name", **fields})]
                )

    def test_explicit_blanks_clear_all_settings(self):
        writes, _ = run(f"mac_address,name,fixed_ip,local_dns,note\n{MAC},new-name,,,\n")
        self.assertEqual(writes, [("PUT", "rest/user/id-1", {
            "name": "new-name", "fixed_ip": "", "use_fixedip": False,
            "local_dns_record": "", "local_dns_record_enabled": False,
            "note": "", "noted": False,
        })])

    def test_new_client_still_gets_every_field(self):
        writes, _ = run(f"mac_address,name\n{MAC},cam\n", clients=[])
        self.assertEqual(
            writes,
            [
                (
                    "POST",
                    "rest/user",
                    {
                        "mac": MAC,
                        "name": "cam",
                        "use_fixedip": False,
                        "fixed_ip": "",
                        "local_dns_record_enabled": False,
                        "local_dns_record": "",
                        "noted": False,
                        "note": "",
                    },
                )
            ],
        )


class DryRunTests(unittest.TestCase):
    def test_lists_each_field_an_update_changes(self):
        writes, lines = run(
            f"mac_address,name,fixed_ip\n{MAC},new-name,\n", "--dry-run"
        )
        self.assertEqual(writes, [])
        self.assertEqual(
            lines,
            [
                f"update {MAC}: name 'old-name' -> 'new-name', "
                "use_fixedip True -> False, fixed_ip '192.0.2.5' -> ''",
                "Dry run: created=0 updated=1 skipped=0",
            ],
        )

    def test_lists_new_clients(self):
        writes, lines = run(f"mac_address,name\n{MAC},cam\n", "--dry-run", clients=[])
        self.assertEqual(writes, [])
        self.assertTrue(lines[0].startswith(f"create {MAC}: name='cam', use_fixedip=False"))
        self.assertEqual(lines[1], "Dry run: created=1 updated=0 skipped=0")

    def test_skipped_clients_and_applied_runs_list_nothing(self):
        _, skipped = run(f"mac_address,name\n{MAC},old-name\n", "--dry-run")
        _, applied = run(f"mac_address,name\n{MAC},new-name\n")
        self.assertEqual(skipped, ["Dry run: created=0 updated=0 skipped=1"])
        self.assertEqual(applied, ["Applied: created=0 updated=1 skipped=0"])

    def test_control_characters_are_escaped(self):
        client = {**existing_client(), "name": "a\x1b[2J"}
        _, lines = run(f"mac_address,name\n{MAC},b\n", "--dry-run", clients=[client])
        self.assertNotIn("\x1b", lines[0])


if __name__ == "__main__":
    unittest.main()
