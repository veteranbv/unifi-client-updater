import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests

import forget_devices_unifi
import get_unifi_devices
import test_api
import update_clients
from unifi import (
    Controller,
    UniFiAuthError,
    client_body,
    connect,
    normalize_mac,
    parse_session_cookie,
    redact_secrets,
    validate_ip,
    validate_site,
    validate_url,
    write_csv,
)


def _fake_response(status_code=200, json_data=None, text=""):
    response = MagicMock(spec=requests.Response)
    response.status_code = status_code
    response.headers = {}
    response.cookies = requests.cookies.RequestsCookieJar()
    response.text = text
    response.json.return_value = json_data if json_data is not None else {}
    if status_code >= 400:
        response.raise_for_status.side_effect = requests.HTTPError(f"HTTP {status_code}")
    else:
        response.raise_for_status.return_value = None
    return response


def _make_controller(session=None, max_retries=2):
    if session is None:
        session = requests.Session()
    session.cookies.set("TOKEN", "secret-token-value", domain="192.0.2.10", path="/")
    session.headers["X-Csrf-Token"] = "secret-csrf-value"
    return Controller(
        "https://192.0.2.10:8443",
        "default",
        session,
        secrets=("secret-token-value", "secret-csrf-value"),
        max_retries=max_retries,
        sleep_fn=lambda _: None,
    )


class SessionLifecycleTests(unittest.TestCase):
    def test_context_manager_closes_and_clears_credentials(self):
        controller = _make_controller()
        with controller as active:
            self.assertIs(active, controller)
            self.assertFalse(active.closed)
            self.assertEqual(active.auth_state, "authenticated")
            self.assertIn("X-Csrf-Token", active.session.headers)
            self.assertEqual(len(list(active.session.cookies)), 1)

        self.assertTrue(controller.closed)
        self.assertEqual(controller.auth_state, "closed")
        self.assertNotIn("X-Csrf-Token", controller.session.headers)
        self.assertEqual(len(list(controller.session.cookies)), 0)

        with self.assertRaises(RuntimeError):
            with controller:
                pass
        with self.assertRaisesRegex(RuntimeError, "session is closed"):
            controller.get(controller.network_api("rest/user"))

    def test_close_closes_the_http_session(self):
        controller = _make_controller()
        with patch.object(controller.session, "close") as close:
            controller.close()
        close.assert_called_once_with()

    def test_connect_closes_the_http_session_when_setup_fails(self):
        env = {
            "UDM_URL": "https://192.0.2.10:8443",
            "UDM_SITE": "default",
            "CSRF_TOKEN": "csrf-val",
            "SESSION_COOKIE": "TOKEN=abc",
        }
        session = MagicMock()
        session.cookies.set.side_effect = RuntimeError("cookie jar failed")
        with (
            patch.dict(os.environ, env),
            patch("unifi.load_dotenv"),
            patch("unifi.requests.Session", return_value=session),
            self.assertRaisesRegex(RuntimeError, "cookie jar failed"),
        ):
            connect()
        session.close.assert_called_once_with()

    def test_auth_failure_invalidates_session_without_retry(self):
        for status_code in (401, 403):
            with self.subTest(status_code=status_code):
                controller = _make_controller(max_retries=2)
                controller.session.request = MagicMock(
                    return_value=_fake_response(status_code=status_code)
                )
                with self.assertRaises(UniFiAuthError):
                    controller.get(controller.network_api("rest/user"))
                self.assertEqual(controller.session.request.call_count, 1)
                self.assertEqual(controller.auth_state, "unauthorized")
                self.assertNotIn("X-Csrf-Token", controller.session.headers)
                self.assertEqual(len(list(controller.session.cookies)), 0)

                # Subsequent requests must fail closed without dispatching HTTP.
                with self.assertRaises(UniFiAuthError):
                    controller.get(controller.network_api("rest/user"))
                self.assertEqual(controller.session.request.call_count, 1)
                controller.close()

    def test_idempotent_get_and_put_retry_transient_errors(self):
        for method in ("get", "put"):
            with self.subTest(method=method):
                controller = _make_controller(max_retries=2)
                controller.session.request = MagicMock(
                    side_effect=[
                        requests.exceptions.Timeout("transient timeout"),
                        _fake_response(status_code=503),
                        _fake_response(status_code=200, json_data={"data": []}),
                    ]
                )
                resp = getattr(controller, method)(controller.network_api("rest/user"))
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(controller.session.request.call_count, 3)
                controller.close()

    def test_post_never_auto_retries_on_transient_error(self):
        controller = _make_controller(max_retries=2)
        controller.session.request = MagicMock(return_value=_fake_response(status_code=503))
        resp = controller.post(controller.network_api("rest/user"), json={"mac": "02:00:00:00:00:01"})
        self.assertEqual(resp.status_code, 503)
        self.assertEqual(controller.session.request.call_count, 1)

        controller.session.request = MagicMock(
            side_effect=requests.exceptions.Timeout("ambiguous post timeout")
        )
        with self.assertRaises(requests.exceptions.Timeout):
            controller.post(controller.network_api("rest/user"), json={"mac": "02:00:00:00:00:01"})
        self.assertEqual(controller.session.request.call_count, 1)
        controller.close()

    def test_repr_and_redact_never_expose_secrets(self):
        controller = _make_controller()
        rendered = repr(controller)
        self.assertNotIn("secret-token-value", rendered)
        self.assertNotIn("secret-csrf-value", rendered)
        leaked = "Error: TOKEN=secret-token-value X-Csrf-Token: secret-csrf-value"
        redacted = controller.redact(leaked)
        self.assertNotIn("secret-token-value", redacted)
        self.assertNotIn("secret-csrf-value", redacted)
        controller.close()

    def test_connect_rejects_empty_token_bad_scheme_and_site_traversal(self):
        base_env = {
            "UDM_URL": "https://192.0.2.10:8443/",
            "UDM_SITE": "default",
            "CSRF_TOKEN": "csrf-val",
            "SESSION_COOKIE": "TOKEN=abc=def=",
        }
        bad_cases = [
            {"SESSION_COOKIE": "TOKEN="},
            {"SESSION_COOKIE": "   "},
            {"SESSION_COOKIE": "TOKEN=abc; Path=/"},
            {"UDM_URL": "//192.0.2.10"},
            {"UDM_URL": "ftp://192.0.2.10"},
            {"UDM_URL": "https://user:pass@192.0.2.10"},
            {"UDM_URL": "https://192.0.2.10?foo=bar"},
            {"UDM_URL": "https://192.0.2.10:"},
            {"UDM_URL": "https://192.0.2.10:0"},
            {"UDM_SITE": "../admin"},
            {"UDM_SITE": "default/sub"},
            {"CSRF_TOKEN": "abc\r\nX-Injected: 1"},
        ]
        for override in bad_cases:
            with self.subTest(override=override):
                env = {**base_env, **override}
                with patch.dict(os.environ, env, clear=False), patch("unifi.load_dotenv"):
                    with self.assertRaises(ValueError):
                        connect()


class ClientValidationAndCsvTests(unittest.TestCase):
    def test_whitespace_optionals_are_disabled_in_client_body(self):
        body = client_body("  cam  ", "   ", "  ", "\t", mac="AA-BB-CC-DD-EE-FF")
        self.assertEqual(
            body,
            {
                "mac": "aa:bb:cc:dd:ee:ff",
                "name": "cam",
                "use_fixedip": False,
                "fixed_ip": "",
                "local_dns_record_enabled": False,
                "local_dns_record": "",
                "noted": False,
                "note": "",
            },
        )

    def test_write_csv_dedups_leading_and_preserves_existing_file_on_error(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "clients.csv"
            write_csv(target, [{"mac": "02:00:00:00:00:01", "name": "sensor"}], ["mac", "mac", "name"])
            original_bytes = target.read_bytes()
            self.assertEqual(original_bytes.decode("utf-8").splitlines()[0], "mac,name")

            with self.assertRaises(ValueError):
                write_csv(target, [{None: "bad"}], ["mac"])
            self.assertEqual(target.read_bytes(), original_bytes)
            self.assertEqual([p.name for p in Path(tmpdir).iterdir()], ["clients.csv"])

    def test_validators_reject_invalid_inputs(self):
        with self.assertRaises(ValueError):
            normalize_mac("aa:bb-cc:dd:ee:ff")
        with self.assertRaises(ValueError):
            validate_ip("192.0.2.1/24")
        with self.assertRaises(ValueError):
            validate_url("//192.0.2.1")
        with self.assertRaises(ValueError):
            validate_site("..")
        with self.assertRaises(ValueError):
            parse_session_cookie("TOKEN=")
        self.assertEqual(redact_secrets("safe text"), "safe text")


class ReconciliationTests(unittest.TestCase):
    def test_preflight_rejects_duplicate_normalized_mac_before_any_write(self):
        rows = [
            {"mac_address": "02:00:00:00:00:01", "name": "cam-1"},
            {"mac_address": "02-00-00-00-00-01", "name": "cam-1-dup"},
        ]
        with self.assertRaises(ValueError):
            update_clients.parse_client_rows(rows, fieldnames=["mac_address", "name"])

    def test_case_insensitive_mac_matching_noop_and_rerun_idempotency(self):
        csv_rows = [
            {
                "mac_address": "02-00-00-00-00-01",
                "name": "alpha",
                "fixed_ip": "192.0.2.11",
                "local_dns": "alpha.example",
                "note": "rack-a",
            },
            {
                "mac_address": "02:00:00:00:00:02",
                "name": "beta",
                "fixed_ip": "192.0.2.12",
                "local_dns": "",
                "note": "",
            },
            {
                "mac_address": "0200.0000.0003",
                "name": "gamma",
                "fixed_ip": "",
                "local_dns": "",
                "note": "",
            },
        ]
        desired = update_clients.parse_client_rows(
            csv_rows,
            fieldnames=["mac_address", "name", "fixed_ip", "local_dns", "note"],
        )
        remote = {
            "02:00:00:00:00:01": {
                "_id": "id-1",
                "mac": "02:00:00:00:00:01",
                "name": "alpha",
                "use_fixedip": True,
                "fixed_ip": "192.0.2.11",
                "local_dns_record_enabled": True,
                "local_dns_record": "alpha.example",
                "noted": True,
                "note": "rack-a",
            },
            "02:00:00:00:00:02": {
                "_id": "id-2",
                "mac": "02:00:00:00:00:02",
                "name": "beta-old",
                "use_fixedip": False,
                "fixed_ip": "",
                "local_dns_record_enabled": False,
                "local_dns_record": "",
                "noted": False,
                "note": "",
            },
        }

        plan = update_clients.plan_client_updates(desired, list(remote.values()))
        self.assertEqual([a.kind for a in plan], ["noop", "update", "create"])

        # Dry run issues zero writes.
        controller = _make_controller()
        controller.session.request = MagicMock()
        dry_summary = update_clients.apply_client_plan(controller, plan, dry_run=True)
        self.assertTrue(dry_summary.dry_run)
        self.assertEqual(dry_summary.skipped, ("02:00:00:00:00:01",))
        self.assertEqual(dry_summary.updated, ("02:00:00:00:00:02",))
        self.assertEqual(dry_summary.created, ("02:00:00:00:00:03",))
        self.assertEqual(controller.session.request.call_count, 0)

        # Real apply updates remote model; second run is all noops (0 writes).
        def fake_request(method, url, timeout=None, json=None, **kwargs):
            if method == "PUT":
                cid = url.rsplit("/", 1)[-1]
                for rec in remote.values():
                    if rec["_id"] == cid:
                        rec.update(json)
                return _fake_response(200)
            if method == "POST":
                mac = json["mac"]
                self.assertNotIn(mac, remote)
                remote[mac] = {"_id": f"id-{len(remote) + 1}", **json}
                return _fake_response(200)
            raise AssertionError(f"Unexpected method {method}")

        controller.session.request = MagicMock(side_effect=fake_request)
        summary1 = update_clients.apply_client_plan(controller, plan, dry_run=False)
        self.assertEqual(summary1.updated, ("02:00:00:00:00:02",))
        self.assertEqual(summary1.created, ("02:00:00:00:00:03",))
        self.assertEqual(controller.session.request.call_count, 2)

        plan2 = update_clients.plan_client_updates(desired, list(remote.values()))
        self.assertEqual([a.kind for a in plan2], ["noop", "noop", "noop"])
        summary2 = update_clients.apply_client_plan(controller, plan2, dry_run=False)
        self.assertEqual(summary2.created, ())
        self.assertEqual(summary2.updated, ())
        self.assertEqual(len(summary2.skipped), 3)
        self.assertEqual(controller.session.request.call_count, 2)
        controller.close()

    def test_missing_id_and_fail_fast_partial_failure_recovery(self):
        desired = update_clients.parse_client_rows(
            [
                {"mac_address": "02:00:00:00:00:10", "name": "one"},
                {"mac_address": "02:00:00:00:00:20", "name": "two"},
            ],
            fieldnames=["mac_address", "name"],
        )
        with self.assertRaises(ValueError):
            update_clients.plan_client_updates(desired, [{"mac": "02:00:00:00:00:10"}])

        # Partial failure: first create succeeds, second fails with 500; loop stops fail-fast.
        controller = _make_controller(max_retries=0)
        created = {}

        def fake_request(method, url, timeout=None, json=None, **kwargs):
            if json["mac"] == "02:00:00:00:00:10":
                created[json["mac"]] = {"_id": "id-10", **json}
                return _fake_response(200)
            return _fake_response(500)

        controller.session.request = MagicMock(side_effect=fake_request)
        plan1 = update_clients.plan_client_updates(desired, [])
        with self.assertRaises(requests.HTTPError):
            update_clients.apply_client_plan(controller, plan1)

        # Second run sees first already created -> noop + single remaining create.
        plan2 = update_clients.plan_client_updates(desired, list(created.values()))
        self.assertEqual([(a.mac, a.kind) for a in plan2], [
            ("02:00:00:00:00:10", "noop"),
            ("02:00:00:00:00:20", "create"),
        ])
        controller.close()

    def test_each_differing_field_plans_an_update(self):
        desired = update_clients.parse_client_rows(
            [
                {
                    "mac_address": "02:00:00:00:00:01",
                    "name": "alpha",
                    "fixed_ip": "192.0.2.11",
                    "local_dns": "alpha.example",
                    "note": "rack-a",
                }
            ]
        )
        same = {
            "_id": "id-1",
            "mac": "02:00:00:00:00:01",
            "name": "alpha",
            "use_fixedip": True,
            "fixed_ip": "192.0.2.11",
            "local_dns_record_enabled": True,
            "local_dns_record": "alpha.example",
            "noted": True,
            "note": "rack-a",
        }
        self.assertEqual(update_clients.plan_client_updates(desired, [same])[0].kind, "noop")
        differences = {
            "name": "beta",
            "use_fixedip": False,
            "fixed_ip": "192.0.2.12",
            "local_dns_record_enabled": False,
            "local_dns_record": "beta.example",
            "noted": False,
            "note": "rack-b",
        }
        for field, value in differences.items():
            with self.subTest(field=field):
                plan = update_clients.plan_client_updates(desired, [{**same, field: value}])
                self.assertEqual(plan[0].kind, "update")

    def test_two_controller_records_for_one_mac_are_refused(self):
        records = [
            {"_id": "id-1", "mac": "02:00:00:00:00:01"},
            {"_id": "id-2", "mac": "02-00-00-00-00-01"},
        ]
        with self.assertRaisesRegex(ValueError, "Duplicate existing client records"):
            update_clients.plan_client_updates([], records)

    def test_failed_update_stops_before_the_next_write(self):
        controller = _make_controller()
        controller.session.request = MagicMock(
            side_effect=[_fake_response(400), _fake_response(200)]
        )
        plan = [
            update_clients.ClientAction("update", "02:00:00:00:00:01", "id-1", {}),
            update_clients.ClientAction("update", "02:00:00:00:00:02", "id-2", {}),
        ]
        with self.assertRaises(requests.HTTPError):
            update_clients.apply_client_plan(controller, plan)
        self.assertEqual(controller.session.request.call_count, 1)
        controller.close()


class UpdateClientsMainTests(unittest.TestCase):
    def _run_main(self, *flags, list_status=200):
        """Run main() for one new client. Return the HTTP methods sent and any HTTP error."""
        controller = _make_controller()
        request = controller.session.request = MagicMock(
            side_effect=[_fake_response(list_status, {"data": []}), _fake_response(200)]
        )
        error = None
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = Path(tmpdir) / "clients.csv"
            csv_path.write_text("mac_address,name\n02:00:00:00:00:01,alpha\n", encoding="utf-8")
            with (
                patch.object(update_clients, "connect", return_value=controller),
                redirect_stdout(io.StringIO()),
            ):
                try:
                    update_clients.main(["--csv", str(csv_path), *flags])
                except requests.HTTPError as exc:
                    error = exc
        self.assertTrue(controller.closed)
        return [call.args[0] for call in request.call_args_list], error

    def test_dry_run_flag_sends_no_write(self):
        self.assertEqual(self._run_main("--dry-run"), (["GET"], None))

    def test_run_without_the_flag_writes(self):
        self.assertEqual(self._run_main(), (["GET", "POST"], None))

    def test_failed_client_list_read_stops_before_any_write(self):
        methods, error = self._run_main(list_status=500)
        self.assertEqual(methods, ["GET"])
        self.assertIsInstance(error, requests.HTTPError)


class ScriptHelpersTests(unittest.TestCase):
    def test_forget_devices_dedups_and_respects_dry_run(self):
        macs = forget_devices_unifi.parse_forget_macs(
            [
                {"mac_address": "02:00:00:00:00:aa"},
                {"mac_address": "02-00-00-00-00-AA"},
                {"mac_address": "0200.0000.00bb"},
            ],
            fieldnames=["mac_address"],
        )
        self.assertEqual(macs, ["02:00:00:00:00:aa", "02:00:00:00:00:bb"])

        controller = _make_controller()
        controller.session.request = MagicMock()
        buf = io.StringIO()
        with redirect_stdout(buf):
            forgotten, failed = forget_devices_unifi.forget_devices(controller, macs, dry_run=True)
        self.assertEqual((forgotten, failed), ([], []))
        self.assertEqual(controller.session.request.call_count, 0)
        controller.close()

    def test_flatten_device_nested_and_deterministic(self):
        nested = {"b": {"z": 1, "a": {"k": "v"}}, "a": "top", "empty": {}}
        snapshot = {"b": {"z": 1, "a": {"k": "v"}}, "a": "top", "empty": {}}
        flat = get_unifi_devices.flatten_device(nested)
        self.assertEqual(flat, {"a": "top", "b.a.k": "v", "b.z": 1})
        self.assertEqual(nested, snapshot)

    def test_api_script_exits_nonzero_on_failure_and_forgets_created_client(self):
        controller = _make_controller(max_retries=0)
        calls = []

        def fake_request(method, url, timeout=None, json=None, **kwargs):
            calls.append((method, url))
            if url.endswith("/self"):
                return _fake_response(500, text="TOKEN=secret-token-value")
            return _fake_response(200)

        controller.session.request = MagicMock(side_effect=fake_request)
        buf = io.StringIO()
        with patch.object(test_api, "connect", return_value=controller), redirect_stdout(buf):
            with self.assertRaises(SystemExit) as ctx:
                test_api.main()
        self.assertEqual(ctx.exception.code, 1)
        self.assertTrue(controller.closed)
        self.assertNotIn("secret-token-value", buf.getvalue())
        self.assertTrue(any(url.endswith("cmd/stamgr") for _, url in calls))


if __name__ == "__main__":
    unittest.main()
