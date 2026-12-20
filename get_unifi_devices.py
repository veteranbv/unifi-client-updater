from unifi import connect, write_csv


def flatten_device(device, prefix=""):
    """Deterministically flatten nested device dictionaries using dotted keys."""
    if not isinstance(device, dict):
        raise ValueError("Device record must be a dict")
    flattened = {}
    for key in sorted(device.keys(), key=str):
        value = device[key]
        full_key = f"{prefix}.{key}" if prefix else str(key)
        if isinstance(value, dict):
            if value:
                flattened.update(flatten_device(value, prefix=full_key))
        else:
            flattened[full_key] = value
    return flattened


def main():
    with connect() as controller:
        response = controller.get(
            controller.network_v2("device"),
            params={
                "separateUnmanaged": "true",
                "includeTrafficUsage": "true",
            },
        )
        response.raise_for_status()
        devices = response.json()["network_devices"]
    rows = [flatten_device(device) for device in devices]
    path = "data/unifi_devices.csv"
    write_csv(path, rows, ["mac", "name", "model", "type", "version", "ip"])
    print(f"UniFi devices data saved to {path}")


if __name__ == "__main__":
    main()
