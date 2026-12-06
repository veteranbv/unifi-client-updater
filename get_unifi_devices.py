from unifi import connect, write_csv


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
    rows = []
    for device in response.json()["network_devices"]:
        flattened = {}
        for key, value in device.items():
            if isinstance(value, dict):
                for sub_key, sub_value in value.items():
                    flattened[f"{key}.{sub_key}"] = sub_value
            else:
                flattened[key] = value
        rows.append(flattened)
    path = "data/unifi_devices.csv"
    write_csv(path, rows, ["mac", "name", "model", "type", "version", "ip"])
    print(f"UniFi devices data saved to {path}")


if __name__ == "__main__":
    main()
