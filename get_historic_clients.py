import csv

from unifi import connect


def main():
    controller = connect()
    response = controller.session.get(
        controller.network_v2("clients/history"),
        params={
            "onlyNonBlocked": "true",
            "includeUnifiDevices": "true",
            "withinHours": "0",
        },
    )
    response.raise_for_status()
    clients_data = response.json()
    csv_file_path = "data/historic_clients.csv"
    fieldnames = set()
    for client in clients_data:
        fieldnames.update(client.keys())
    common_fields = ["mac", "name", "fixed_ip", "use_fixedip", "ip"]
    fieldnames = fieldnames - set(common_fields)
    final_fieldnames = common_fields + sorted(fieldnames)
    with open(csv_file_path, "w", newline="") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=final_fieldnames)
        writer.writeheader()
        writer.writerows(clients_data)
    print(f"Historic clients data saved to {csv_file_path}")


if __name__ == "__main__":
    main()
