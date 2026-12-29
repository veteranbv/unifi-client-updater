import importlib
import os
import unittest
from pathlib import Path
from unittest import mock

import requests

from unifi import DEFAULT_TIMEOUT, connect

ENV_KEYS = ("UDM_URL", "UDM_SITE", "CSRF_TOKEN", "SESSION_COOKIE")
SCRIPTS = (
    "forget_devices_unifi",
    "get_active_clients",
    "get_historic_clients",
    "get_unifi_devices",
    "test_api",
    "update_clients",
)


class ConnectTests(unittest.TestCase):
    def setUp(self):
        patch_env = mock.patch.dict(os.environ)
        patch_env.start()
        self.addCleanup(patch_env.stop)
        os.environ.pop("UNIFI_TLS_VERIFY", None)
        os.environ.pop("UNIFI_CA_CERT", None)
        dotenv = mock.patch("unifi.load_dotenv")
        dotenv.start()
        self.addCleanup(dotenv.stop)
        os.environ["UDM_URL"] = "https://192.168.1.1:8443/"
        os.environ["UDM_SITE"] = "default"
        os.environ["CSRF_TOKEN"] = "csrf-token"
        os.environ["SESSION_COOKIE"] = "TOKEN=abc=def="

    def test_tls_settings(self):
        os.environ["UNIFI_CA_CERT"] = "/private/controller.pem"
        with connect() as controller:
            self.assertEqual(controller.session.verify, "/private/controller.pem")
        os.environ["UNIFI_TLS_VERIFY"] = "insecure"
        with self.assertRaisesRegex(ValueError, "conflicts"):
            connect()
        del os.environ["UNIFI_CA_CERT"]
        with connect() as controller:
            self.assertIs(controller.session.verify, False)
        os.environ["UNIFI_TLS_VERIFY"] = "typo"
        with self.assertRaisesRegex(ValueError, "UNIFI_TLS_VERIFY"):
            connect()

    def test_cookie_keeps_equals_and_host_omits_port(self):
        controller = connect()
        self.assertEqual(controller.url, "https://192.168.1.1:8443")
        self.assertEqual(controller.site, "default")
        self.assertIs(controller.session.verify, True)
        self.assertEqual(controller.session.headers["X-Csrf-Token"], "csrf-token")
        cookies = [
            (cookie.name, cookie.value, cookie.domain)
            for cookie in controller.session.cookies
        ]
        self.assertEqual(cookies, [("TOKEN", "abc=def=", "192.168.1.1")])
        self.assertEqual(
            controller.network_api("stat/sta"),
            "https://192.168.1.1:8443/proxy/network/api/s/default/stat/sta",
        )
        self.assertEqual(
            controller.network_v2("clients/active"),
            "https://192.168.1.1:8443/proxy/network/v2/api/site/default/clients/active",
        )

    def test_cookie_is_sent_for_every_kind_of_host(self):
        for url in (
            "https://192.0.2.10",
            "https://unifi.example:8443",
            "https://unifi",
            "https://UniFi:8443",
            "https://localhost",
            "https://[2001:db8::1]",
            "https://[2001:db8::1]:8443",
            "https://[::ffff:192.0.2.10]",
        ):
            with self.subTest(url=url):
                os.environ["UDM_URL"] = url
                with connect() as controller:
                    request = requests.Request("GET", controller.network_api("rest/user"))
                    prepared = controller.session.prepare_request(request)
                self.assertEqual(prepared.headers.get("Cookie"), "TOKEN=abc=def=")

    def test_cookie_is_not_sent_to_another_host(self):
        for url in ("https://unifi", "https://[2001:db8::1]", "https://192.0.2.10"):
            with self.subTest(url=url):
                os.environ["UDM_URL"] = url
                with connect() as controller:
                    request = requests.Request("GET", "https://other/x")
                    prepared = controller.session.prepare_request(request)
                self.assertIsNone(prepared.headers.get("Cookie"))

    def test_cookie_without_token_prefix_is_kept_whole(self):
        os.environ["SESSION_COOKIE"] = "abc=def="
        cookies = list(connect().session.cookies)
        self.assertEqual(cookies[0].value, "abc=def=")

    def test_cookie_and_csrf_token_are_redacted(self):
        with connect() as controller:
            for secret in ("abc=def=", "csrf-token"):
                with self.subTest(secret=secret):
                    self.assertEqual(controller.redact(f"got {secret}!"), "got [REDACTED]!")

    def test_every_request_has_a_time_limit(self):
        answer = requests.Response()
        answer.status_code = 200
        with connect() as controller:
            controller.session.request = mock.Mock(return_value=answer)
            for send in (controller.get, controller.put, controller.post):
                send("https://192.168.1.1/x")
            controller.get("https://192.168.1.1/x", timeout=5)
            limits = [call.kwargs["timeout"] for call in controller.session.request.mock_calls]
        self.assertEqual(limits, [DEFAULT_TIMEOUT, DEFAULT_TIMEOUT, DEFAULT_TIMEOUT, 5])

    def test_missing_session_cookie_raises(self):
        os.environ["SESSION_COOKIE"] = ""
        with self.assertRaises(ValueError):
            connect()

    def test_url_without_host_raises(self):
        os.environ["UDM_URL"] = "not-a-url"
        with self.assertRaises(ValueError):
            connect()


class SessionOwnerTests(unittest.TestCase):
    def test_scripts_leave_session_setup_to_connect(self):
        root = Path(__file__).resolve().parents[1]
        needles = (
            "SESSION_COOKIE",
            "CSRF_TOKEN",
            "UDM_URL",
            "UDM_SITE",
            "verify=False",
            "session.verify",
            "cookies.set",
            "load_dotenv",
        )
        hits = []
        for path in sorted(root.glob("*.py")):
            if path.name == "unifi.py":
                continue
            text = path.read_text()
            for needle in needles:
                if needle in text:
                    hits.append(
                        f"{path.name} contains {needle}. Call unifi.connect() instead of copying session setup."
                    )
        self.assertEqual(hits, [])

    def test_unverified_https_warning_is_not_silenced(self):
        root = Path(__file__).resolve().parents[1]
        hits = []
        for path in sorted(root.glob("*.py")):
            for lineno, line in enumerate(path.read_text().splitlines(), 1):
                if "InsecureRequestWarning" in line or "disable_warnings" in line:
                    hits.append(
                        f"{path.name}:{lineno} silences InsecureRequestWarning. "
                        "Leave the warning. unifi.connect() is where verify is set."
                    )
        self.assertEqual(hits, [])

    def test_scripts_do_not_connect_on_import(self):
        for key in ENV_KEYS:
            os.environ.pop(key, None)
        for name in SCRIPTS:
            importlib.import_module(name)
