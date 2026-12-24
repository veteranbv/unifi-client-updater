import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

import requests

import update_clients
from unifi import connect

CLIENTS = [
    {"_id": "1", "mac": "02:00:00:00:00:01", "name": "old one"},
    {"_id": "2", "mac": "02:00:00:00:00:02", "name": "old two"},
]


class RenewingController:
    """A real HTTP server that renews the session with its first answer.

    A write needs the CSRF token that belongs to its TOKEN cookie.
    """

    def __init__(self, header):
        self.writes = writes = []

        class Handler(BaseHTTPRequestHandler):
            def answer(self):
                self.rfile.read(int(self.headers.get("Content-Length", 0)))
                cookie, csrf_token = self.headers.get("Cookie"), self.headers.get("X-Csrf-Token")
                allowed = (cookie, csrf_token) in (
                    ("TOKEN=first-cookie", "first-csrf"),
                    ("TOKEN=second-cookie", "second-csrf"),
                )
                if self.command != "GET":
                    writes.append((cookie, csrf_token))
                body = json.dumps({"meta": {"rc": "ok"}, "data": CLIENTS}).encode()
                self.send_response(200 if allowed else 403)
                if cookie == "TOKEN=first-cookie":
                    self.send_header("Set-Cookie", "TOKEN=second-cookie; path=/; httponly")
                    self.send_header(header, "second-csrf")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_PUT = answer

            def log_message(self, *args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )

    def connect(self, host):
        settings = {
            "UDM_URL": f"http://{host}:{self.server.server_port}",
            "UDM_SITE": "default",
            "CSRF_TOKEN": "first-csrf",
            "SESSION_COOKIE": "TOKEN=first-cookie",
        }
        with mock.patch("unifi.load_dotenv"), mock.patch.dict("os.environ", settings):
            return connect()

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()


class RenewedSessionTests(unittest.TestCase):
    def test_an_update_goes_on_when_the_controller_renews_the_session(self):
        specs = [
            update_clients.ClientSpec(client["mac"], "new", None, None, None) for client in CLIENTS
        ]
        # The cookie jar stores a name without a dot differently.
        for host in ("127.0.0.1", "localhost"):
            for header in ("X-Csrf-Token", "X-Updated-Csrf-Token"):
                with (
                    self.subTest(host=host, header=header),
                    RenewingController(header) as server,
                    server.connect(host) as controller,
                ):
                    response = controller.get(controller.network_api("rest/user"))
                    actions = update_clients.plan_client_updates(specs, response.json()["data"])
                    summary = update_clients.apply_client_plan(controller, actions)
                    self.assertEqual(summary.updated, tuple(client["mac"] for client in CLIENTS))
                    self.assertEqual(server.writes, [("TOKEN=second-cookie", "second-csrf")] * 2)
                    self.assertEqual(
                        controller.redact("first-cookie first-csrf second-cookie second-csrf"),
                        " ".join(["[REDACTED]"] * 4),
                    )

    def test_an_answer_without_a_new_token_keeps_the_old_one(self):
        with RenewingController("X-Other") as server, server.connect("127.0.0.1") as controller:
            for value in (None, ""):
                response = requests.Response()
                response.status_code = 200
                if value is not None:
                    response.headers["X-Csrf-Token"] = value
                with mock.patch.object(controller.session, "request", return_value=response):
                    controller.get(controller.url)
                self.assertEqual(controller.session.headers["X-Csrf-Token"], "first-csrf")


if __name__ == "__main__":
    unittest.main()
