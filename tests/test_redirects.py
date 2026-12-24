import contextlib
import io
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

import requests

import forget_devices_unifi
import test_api
from unifi import Controller, UniFiRedirectError, redirect_target

MAC = "02:00:00:00:00:01"


def redirect(location, status=302):
    response = requests.Response()
    response.status_code = status
    if location is not None:
        response.headers["Location"] = location
    return response


class RedirectServer:
    """A real HTTP server, so requests' own redirect handling is what gets tested."""

    def __init__(self, status):
        self.seen = seen = []

        class Handler(BaseHTTPRequestHandler):
            def answer(self):
                seen.append((self.command, self.path))
                self.rfile.read(int(self.headers.get("Content-Length", 0)))
                moved = self.path.startswith("/new")
                self.send_response(200 if moved else status)
                if not moved:
                    self.send_header("Location", "/new" + self.path)
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_GET = do_PUT = do_POST = answer

            def log_message(self, *args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )

    def __enter__(self):
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()


class RedirectTests(unittest.TestCase):
    def test_no_method_follows_a_redirect(self):
        for status in (301, 302, 303, 307, 308):
            for method in ("get", "put", "post"):
                with (
                    self.subTest(status=status, method=method),
                    RedirectServer(status) as server,
                    Controller(server.url, "default", requests.Session()) as controller,
                ):
                    kwargs = {} if method == "get" else {"json": {"name": "one"}}
                    with self.assertRaisesRegex(UniFiRedirectError, f"HTTP {status}"):
                        getattr(controller, method)(server.url + "/x", **kwargs)
                    self.assertEqual(server.seen, [(method.upper(), "/x")])

    def test_a_redirect_without_a_location_is_not_success(self):
        controller = Controller("https://192.0.2.10", "default", requests.Session())
        controller.session.request = mock.Mock(return_value=redirect(None, 300))
        with self.assertRaises(UniFiRedirectError):
            controller.post("https://192.0.2.10/x")

    def test_target_shows_only_scheme_host_and_port(self):
        url = "http://unifi.example/proxy/x"
        for location, expected in (
            ("https://unifi.example/proxy/x?token=abc", "https://unifi.example"),
            ("https://user:pw@new.example:8443/x", "https://new.example:8443"),
            ("https://[2001:db8::1]:8443/x", "https://[2001:db8::1]:8443"),
            ("/login", "http://unifi.example"),
            ("https://[bad", "an address that could not be read"),
            ("https://unifi.example:99999/", "an address that could not be read"),
        ):
            with self.subTest(location=location):
                self.assertEqual(redirect_target(url, redirect(location)), expected)

    def test_forget_devices_does_not_report_success(self):
        output = io.StringIO()
        with (
            RedirectServer(302) as server,
            Controller(server.url, "default", requests.Session()) as controller,
            contextlib.redirect_stdout(output),
            self.assertRaises(UniFiRedirectError),
        ):
            forget_devices_unifi.forget_devices(controller, [MAC])
        self.assertEqual(output.getvalue(), "")

    def test_api_script_accepts_a_redirect_on_the_start_page_only(self):
        output = io.StringIO()
        with (
            RedirectServer(302) as server,
            Controller(server.url, "default", requests.Session()) as controller,
            mock.patch.object(test_api, "connect", return_value=controller),
            contextlib.redirect_stdout(output),
            self.assertRaises(UniFiRedirectError),
        ):
            test_api.main()
        self.assertIn("UDM SE is reachable.", output.getvalue())
        self.assertEqual(
            server.seen, [("GET", "/"), ("GET", "/proxy/network/api/s/default/self")]
        )


if __name__ == "__main__":
    unittest.main()
