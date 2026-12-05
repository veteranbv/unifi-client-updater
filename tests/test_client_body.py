import unittest
from pathlib import Path

from unifi import client_body


class ClientBodyTests(unittest.TestCase):
    def test_create_and_update_share_every_field_except_mac(self):
        create = client_body("cam", "10.0.0.8", "cam.lan", "front", mac="aa:bb:cc:dd:ee:ff")
        update = client_body("cam", "10.0.0.8", "cam.lan", "front")
        self.assertEqual(create["mac"], "aa:bb:cc:dd:ee:ff")
        shared = dict(create)
        del shared["mac"]
        self.assertEqual(shared, update)

    def test_blank_optionals_are_disabled(self):
        self.assertEqual(
            client_body("cam", "", None, ""),
            {
                "name": "cam",
                "use_fixedip": False,
                "fixed_ip": "",
                "local_dns_record_enabled": False,
                "local_dns_record": "",
                "noted": False,
                "note": "",
            },
        )


class ClientBodyOwnerTests(unittest.TestCase):
    def test_scripts_do_not_build_client_bodies(self):
        root = Path(__file__).resolve().parents[1]
        needles = ('"use_fixedip":', "local_dns_record", '"noted":')
        hits = []
        for path in sorted(root.glob("*.py")):
            if path.name == "unifi.py":
                continue
            for lineno, line in enumerate(path.read_text().splitlines(), 1):
                for needle in needles:
                    if needle in line:
                        hits.append(
                            f"{path.name}:{lineno} sets {needle}. Call unifi.client_body."
                        )
        self.assertEqual(hits, [])
