import argparse
import csv
import re
from dataclasses import dataclass

import requests

from unifi import (
    UniFiError,
    client_body,
    client_changes,
    client_matches_body,
    client_update_body,
    connect,
    normalize_mac,
    refusal_reason,
    validate_ip,
)

CSV_COLUMNS = ("mac_address", "name", "fixed_ip", "local_dns", "note")


@dataclass(frozen=True)
class ClientSpec:
    mac: str
    name: str
    # None means the CSV has no value for this column: keep what the client has.
    # A blank string clears the setting.
    fixed_ip: str | None
    local_dns: str | None
    note: str | None


@dataclass(frozen=True)
class ClientAction:
    kind: str  # "noop" | "update" | "create"
    mac: str
    client_id: str | None
    body: dict
    changes: tuple = ()  # (field, current, desired) for each field an update changes


@dataclass(frozen=True)
class ReconciliationSummary:
    dry_run: bool
    created: tuple[str, ...]
    updated: tuple[str, ...]
    skipped: tuple[str, ...]


def refuse_wrong_columns(fieldnames):
    """Raise for a column that is there twice, and for a lookalike of one that is missing."""

    def letters(name):
        return re.sub(r"[^a-z0-9]", "", name.casefold())

    for column in CSV_COLUMNS:
        if fieldnames.count(column) > 1:
            raise ValueError(f"CSV column {column!r} is there more than once")
        for name in fieldnames:
            if column not in fieldnames and letters(name) == letters(column):
                raise ValueError(f"CSV column {name!r} must be named {column!r}")


def parse_client_rows(rows, fieldnames=None):
    """Validate and normalize all client CSV rows up front before any API write."""
    if fieldnames is not None:
        refuse_wrong_columns(fieldnames)
        required = {"mac_address", "name"}
        missing_cols = sorted(required - set(fieldnames))
        if missing_cols:
            raise ValueError("Missing required CSV columns: " + ", ".join(missing_cols))

    specs = []
    seen_macs = set()
    for index, row in enumerate(rows, start=1):
        if not isinstance(row, dict):
            raise ValueError(f"Row {index}: expected mapping")
        if None in row:
            raise ValueError(f"Row {index}: contains unexpected extra columns")
        raw_mac = row.get("mac_address")
        raw_name = row.get("name")
        try:
            mac = normalize_mac(raw_mac)
            raw_ip = row.get("fixed_ip")
            fixed_ip = None if raw_ip is None else validate_ip(raw_ip)
            if not isinstance(raw_name, str) or not raw_name.strip():
                raise ValueError("Client name must be a non-empty string")
            name = raw_name.strip()
            raw_dns = row.get("local_dns")
            if raw_dns is not None and not isinstance(raw_dns, str):
                raise ValueError("local_dns must be a string or None")
            raw_note = row.get("note")
            if raw_note is not None and not isinstance(raw_note, str):
                raise ValueError("note must be a string or None")
            local_dns = None if raw_dns is None else raw_dns.strip()
            note = None if raw_note is None else raw_note.strip()
        except ValueError as exc:
            raise ValueError(f"Row {index}: {exc}") from exc

        if mac in seen_macs:
            raise ValueError(f"Row {index}: duplicate MAC address {mac}")
        seen_macs.add(mac)
        specs.append(
            ClientSpec(
                mac=mac,
                name=name,
                fixed_ip=fixed_ip,
                local_dns=local_dns,
                note=note,
            )
        )
    return specs


def load_client_csv(csv_path):
    # Excel starts a "CSV UTF-8" file with a byte order mark. utf-8-sig drops it.
    with open(csv_path, encoding="utf-8-sig", newline="") as csv_file:
        reader = csv.DictReader(csv_file)
        if reader.fieldnames is None:
            raise ValueError("CSV file is empty or missing a header row")
        specs = parse_client_rows(reader, fieldnames=reader.fieldnames)
    ignored = [name for name in reader.fieldnames if name.strip() and name not in CSV_COLUMNS]
    if ignored:
        print("Ignored columns: " + ", ".join(repr(name) for name in ignored))
    return specs


def plan_client_updates(desired_specs, existing_clients):
    """Compute a deterministic create/update/noop plan without mutating remote state."""
    existing_by_mac = {}
    for item in existing_clients:
        if not isinstance(item, dict):
            continue
        raw_mac = item.get("mac")
        if not isinstance(raw_mac, str) or not raw_mac.strip():
            continue
        try:
            mac = normalize_mac(raw_mac)
        except ValueError:
            continue
        if mac in existing_by_mac and existing_by_mac[mac].get("_id") != item.get("_id"):
            raise ValueError(f"Duplicate existing client records for MAC {mac}")
        existing_by_mac[mac] = item

    actions = []
    seen_macs = set()
    for spec in desired_specs:
        mac = normalize_mac(spec.mac)
        if mac in seen_macs:
            raise ValueError(f"Duplicate MAC address in desired specs: {mac}")
        seen_macs.add(mac)

        existing = existing_by_mac.get(mac)
        if existing is not None:
            client_id = existing.get("_id")
            if not isinstance(client_id, str) or not client_id.strip():
                raise ValueError(f"Existing client {mac} is missing _id")
            body = client_update_body(spec.name, spec.fixed_ip, spec.local_dns, spec.note)
            if client_matches_body(existing, body):
                actions.append(
                    ClientAction(
                        kind="noop",
                        mac=mac,
                        client_id=client_id.strip(),
                        body=body,
                    )
                )
            else:
                actions.append(
                    ClientAction(
                        kind="update",
                        mac=mac,
                        client_id=client_id.strip(),
                        body=body,
                        changes=client_changes(existing, body),
                    )
                )
        else:
            body = client_body(
                spec.name,
                spec.fixed_ip,
                spec.local_dns,
                spec.note,
                mac=mac,
            )
            actions.append(
                ClientAction(
                    kind="create",
                    mac=mac,
                    client_id=None,
                    body=body,
                )
            )
    return actions


def send_write(controller, send, path, action):
    """Send one write. If it fails, add to the error which client it was and why."""
    try:
        response = send(controller.network_api(path), json=action.body)
        response.raise_for_status()
    except (requests.RequestException, UniFiError) as exc:
        response = getattr(exc, "response", None)
        reason = None if response is None else refusal_reason(response)
        exc.add_note(
            f"Failed to {action.kind} {action.mac} ({action.body.get('name')!r})"
            + (f": {controller.redact(reason)}" if reason else "")
        )
        exc.add_note("Clients before it in the CSV are saved. Clients after it were not changed.")
        raise


def apply_client_plan(controller, actions, *, dry_run=False):
    """Apply a planned reconciliation fail-fast, or preview without writes when dry_run=True."""
    created = []
    updated = []
    skipped = []
    created_macs = set()

    if dry_run:
        for action in actions:
            if action.kind == "create":
                created.append(action.mac)
            elif action.kind == "update":
                updated.append(action.mac)
            elif action.kind == "noop":
                skipped.append(action.mac)
            else:
                raise ValueError(f"Unknown action kind: {action.kind!r}")
        return ReconciliationSummary(
            dry_run=True,
            created=tuple(created),
            updated=tuple(updated),
            skipped=tuple(skipped),
        )

    for action in actions:
        if action.kind == "noop":
            skipped.append(action.mac)
            continue
        if action.kind == "update":
            if not action.client_id:
                raise ValueError(f"Update action for {action.mac} is missing client_id")
            send_write(controller, controller.put, f"rest/user/{action.client_id}", action)
            updated.append(action.mac)
        elif action.kind == "create":
            if action.mac in created_macs:
                raise ValueError(f"Refusing duplicate create for {action.mac}")
            send_write(controller, controller.post, "rest/user", action)
            created_macs.add(action.mac)
            created.append(action.mac)
        else:
            raise ValueError(f"Unknown action kind: {action.kind!r}")

    return ReconciliationSummary(
        dry_run=False,
        created=tuple(created),
        updated=tuple(updated),
        skipped=tuple(skipped),
    )


def describe_plan(actions):
    """Return one line for each client a plan would create or update."""
    lines = []
    for action in actions:
        if action.kind == "create":
            details = ", ".join(
                f"{field}={value!r}" for field, value in action.body.items() if field != "mac"
            )
        elif action.kind == "update":
            details = ", ".join(
                f"{field} {current!r} -> {desired!r}"
                for field, current, desired in action.changes
            )
        else:
            continue
        lines.append(f"{action.kind} {action.mac}: {details}")
    return lines


def build_parser():
    parser = argparse.ArgumentParser(description="Reconcile UniFi clients from a CSV file.")
    parser.add_argument(
        "--csv",
        default="data/client_list.csv",
        help="Path to the desired client CSV file (default: data/client_list.csv).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate and plan changes without sending PUT or POST writes.",
    )
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    desired_specs = load_client_csv(args.csv)

    with connect() as controller:
        response = controller.get(controller.network_api("rest/user"))
        response.raise_for_status()
        existing_clients = response.json()["data"]
        actions = plan_client_updates(desired_specs, existing_clients)
        summary = apply_client_plan(controller, actions, dry_run=args.dry_run)

    if summary.dry_run:
        for line in describe_plan(actions):
            print(line)
    prefix = "Dry run" if summary.dry_run else "Applied"
    print(
        f"{prefix}: created={len(summary.created)} "
        f"updated={len(summary.updated)} skipped={len(summary.skipped)}"
    )
    return summary


if __name__ == "__main__":
    main()
