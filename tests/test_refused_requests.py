import contextlib
import io
import json
import os
import tempfile
import traceback
import unittest
from unittest import mock

import requests

import forget_devices_unifi
import test_api
import update_clients
from unifi import Controller, UniFiError, UniFiRefusedError

MAC_1 = "02:00:00:00:00:01"
MAC_2 = "02:00:00:00:00:02"
REFUSED = {"meta": {"rc": "error", "msg": "api.err.Refused"}, "data": []}


def answer(payload, status=200):
    response = requests.Response()
    response.status_code = status
    response._content = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    return response


def ok(data=()):
    return answer({"meta": {"rc": "ok"}, "data": list(data)})


def controller_answering(*answers, secrets=()):
    controller = Controller(
        "https://192.0.2.10", "default", requests.Session(), secrets=secrets, sleep_fn=lambda _: None
    )
    controller.session.request = mock.Mock(side_effect=list(answers))
    return controller


def sent(controller):
    return [call.args[0] for call in controller.session.request.call_args_list]


class RequestTests(unittest.TestCase):
    def test_every_method_raises_once_on_a_refusal(self):
        for method in ("get", "put", "post"):
            for status in (200, 201):
                with self.subTest(method=method, status=status):
                    controller = controller_answering(answer(REFUSED, status), ok())
                    with self.assertRaisesRegex(UniFiRefusedError, "api.err.Refused"):
                        getattr(controller, method)("https://192.0.2.10/x")
                    self.assertEqual(sent(controller), [method.upper()])

    def test_answers_that_are_not_refusals_are_returned(self):
        payloads = (
            {"meta": {"rc": "ok"}, "data": []},
            {"meta": "error"},
            {"meta": {}},
            {"network_devices": []},
            [{"mac": MAC_1}],
            b"<html>UniFi OS</html>",
            b"",
        )
        for payload in payloads:
            with self.subTest(payload=payload):
                expected = answer(payload)
                self.assertIs(controller_answering(expected).get("https://192.0.2.10/x"), expected)

    def test_http_errors_keep_their_status_for_the_caller(self):
        expected = answer(REFUSED, 400)
        self.assertIs(controller_answering(expected).post("https://192.0.2.10/x"), expected)

    def test_a_refusal_without_a_reason_is_still_a_refusal(self):
        for message in ({}, {"msg": ""}, {"msg": 7}):
            with self.subTest(message=message):
                controller = controller_answering(answer({"meta": {"rc": "error", **message}}))
                with self.assertRaisesRegex(UniFiRefusedError, "no reason given"):
                    controller.get("https://192.0.2.10/x")

    def test_the_reason_is_redacted(self):
        refused = answer({"meta": {"rc": "error", "msg": "bad token example-secret-value"}})
        controller = controller_answering(refused, secrets=("example-secret-value",))
        with self.assertRaises(UniFiRefusedError) as caught:
            controller.get("https://192.0.2.10/x")
        self.assertNotIn("example-secret-value", str(caught.exception))


class ScriptTests(unittest.TestCase):
    def update(self, *answers):
        controller = controller_answering(*answers)
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "clients.csv")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(f"mac_address,name\n{MAC_1},one\n{MAC_2},two\n")
            with (
                mock.patch.object(update_clients, "connect", return_value=controller),
                contextlib.redirect_stdout(output),
                self.assertRaises((UniFiError, requests.RequestException)) as caught,
            ):
                update_clients.main(["--csv", path])
        self.assertEqual(output.getvalue(), "")
        self.failure = caught.exception
        return sent(controller)

    def test_update_clients_stops_at_a_refused_write(self):
        self.assertEqual(self.update(ok(), answer(REFUSED), ok()), ["GET", "POST"])

    def test_update_clients_writes_nothing_when_the_client_list_is_refused(self):
        self.assertEqual(self.update(answer(REFUSED), ok(), ok()), ["GET"])
        self.assertIsInstance(self.failure, UniFiRefusedError)
        self.assertFalse(hasattr(self.failure, "__notes__"))

    def test_update_clients_names_the_client_that_failed(self):
        existing = ok([{"_id": "id-2", "mac": MAC_2, "name": "old"}])
        timeout = requests.ReadTimeout("read timed out")
        for answers, line, error in (
            (
                (ok(), answer(REFUSED, 400)),
                f"Failed to create {MAC_1} ('one'): api.err.Refused",
                requests.HTTPError,
            ),
            (
                (existing, ok(), answer(REFUSED, 400)),
                f"Failed to update {MAC_2} ('two'): api.err.Refused",
                requests.HTTPError,
            ),
            ((ok(), answer(REFUSED)), f"Failed to create {MAC_1} ('one')", UniFiRefusedError),
            ((ok(), timeout), f"Failed to create {MAC_1} ('one')", requests.ReadTimeout),
        ):
            with self.subTest(line=line, error=error.__name__):
                self.update(*answers)
                self.assertIsInstance(self.failure, error)
                notes = "".join(traceback.format_exception_only(self.failure))
                self.assertIn(line, notes.splitlines())
                self.assertIn("Clients before it in the CSV are saved.", notes)

    def test_the_reason_of_a_failed_write_is_redacted(self):
        reason = {"meta": {"rc": "error", "msg": "bad token example-secret-value"}}
        controller = controller_answering(answer(reason, 400), secrets=("example-secret-value",))
        action = update_clients.ClientAction("create", MAC_1, None, {"mac": MAC_1, "name": "one"})
        with self.assertRaises(requests.HTTPError) as caught:
            update_clients.apply_client_plan(controller, [action])
        notes = "".join(traceback.format_exception_only(caught.exception))
        self.assertIn("bad token [REDACTED]", notes)
        self.assertNotIn("example-secret-value", notes)

    def test_forget_devices_reports_a_refusal_and_goes_on(self):
        controller = controller_answering(answer(REFUSED), ok())
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = forget_devices_unifi.forget_devices(controller, [MAC_1, MAC_2])
        self.assertEqual(result, ([MAC_2], [MAC_1]))
        lines = output.getvalue().splitlines()
        self.assertTrue(lines[0].startswith(f"Error forgetting device {MAC_1}: "))
        self.assertIn("api.err.Refused", lines[0])
        self.assertEqual(lines[1], f"Device {MAC_2} successfully forgotten.")

    def test_api_script_names_the_test_client_it_could_not_forget(self):
        controller = controller_answering(answer(b"<html>"), ok(), ok(), ok(), answer(REFUSED))
        output = io.StringIO()
        with (
            mock.patch.object(test_api, "connect", return_value=controller),
            mock.patch.object(test_api, "generate_random_mac", return_value=MAC_1),
            contextlib.redirect_stdout(output),
            self.assertRaises(SystemExit) as caught,
        ):
            test_api.main()
        self.assertEqual(caught.exception.code, 1)
        self.assertIn(f"Error forgetting test client {MAC_1}: ", output.getvalue())
        self.assertIn("api.err.Refused", output.getvalue())


if __name__ == "__main__":
    unittest.main()
