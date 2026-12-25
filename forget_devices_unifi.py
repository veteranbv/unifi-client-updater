import argparse
import csv
import sys

from unifi import UniFiRefusedError, connect, normalize_mac


def parse_forget_macs(rows, fieldnames=None):
    """Validate, normalize, and deduplicate MAC addresses before sending forget commands."""
    if fieldnames is not None and "mac_address" not in fieldnames:
        raise ValueError("Missing required CSV column: mac_address")
    if fieldnames is not None and fieldnames.count("mac_address") > 1:
        raise ValueError("CSV column 'mac_address' is there more than once")

    macs = []
    seen = set()
    for index, row in enumerate(rows, start=1):
        if not isinstance(row, dict):
            raise ValueError(f"Row {index}: expected mapping")
        try:
            mac = normalize_mac(row.get("mac_address"))
        except ValueError as exc:
            raise ValueError(f"Row {index}: {exc}") from exc
        if mac not in seen:
            seen.add(mac)
            macs.append(mac)
    return macs


def load_forget_csv(csv_path):
    # Excel starts a "CSV UTF-8" file with a byte order mark. utf-8-sig drops it.
    with open(csv_path, encoding="utf-8-sig", newline="") as csv_file:
        reader = csv.DictReader(csv_file)
        if reader.fieldnames is None:
            raise ValueError("CSV file is empty or missing a header row")
        return parse_forget_macs(reader, fieldnames=reader.fieldnames)


def forget_devices(controller, macs, *, dry_run=False):
    forgotten = []
    failed = []
    if dry_run:
        for mac in macs:
            print(f"[dry-run] Would forget device {mac}.")
        return forgotten, failed

    for mac in macs:
        try:
            response = controller.post(
                controller.network_api("cmd/stamgr"),
                json={"cmd": "forget-sta", "macs": [mac]},
            )
        except UniFiRefusedError as exc:
            failed.append(mac)
            print(f"Error forgetting device {mac}: {exc}")
            continue
        if response.status_code == 200:
            forgotten.append(mac)
            print(f"Device {mac} successfully forgotten.")
        else:
            failed.append(mac)
            print(
                f"Error forgetting device {mac} (HTTP {response.status_code}): "
                f"{controller.redact(response.text)}"
            )
    return forgotten, failed


def build_parser():
    parser = argparse.ArgumentParser(description="Forget UniFi devices listed in a CSV file.")
    parser.add_argument(
        "--csv",
        default="data/forget_devices.csv",
        help="Path to the CSV file with a mac_address column (default: data/forget_devices.csv).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate MAC addresses and preview targets without sending commands.",
    )
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    macs = load_forget_csv(args.csv)
    with connect() as controller:
        _, failed = forget_devices(controller, macs, dry_run=args.dry_run)
    if failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
