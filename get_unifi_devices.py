import csv

from unifi import connect


def main():
    controller = connect()
    response = controller.session.get(
        controller.network_v2("device"),
        params={
            "separateUnmanaged": "true",
            "includeTrafficUsage": "true",
        },
    )
    response.raise_for_status()
    devices_data = response.json()
    csv_file_path = "data/unifi_devices.csv"
    flattened_devices = []
    for device in devices_data["network_devices"]:
        flattened_device = {}
        for key, value in device.items():
            if isinstance(value, dict):
                for sub_key, sub_value in value.items():
                    flattened_device[f"{key}.{sub_key}"] = sub_value
            else:
                flattened_device[key] = value
        flattened_devices.append(flattened_device)
    fieldnames = set()
    for device in flattened_devices:
        fieldnames.update(device.keys())
    common_fields = ["mac", "name", "model", "type", "version", "ip"]
    fieldnames = fieldnames - set(common_fields)
    final_fieldnames = common_fields + sorted(fieldnames)
    with open(csv_file_path, "w", newline="") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=final_fieldnames)
        writer.writeheader()
        writer.writerows(flattened_devices)
    print(f"UniFi devices data saved to {csv_file_path}")


if __name__ == "__main__":
    main()
