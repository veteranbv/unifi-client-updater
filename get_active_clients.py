from unifi import CLIENT_COLUMNS, connect, write_csv


def main():
    with connect() as controller:
        response = controller.get(
            controller.network_v2("clients/active"),
            params={
                "includeTrafficUsage": "true",
                "includeUnifiDevices": "true",
            },
        )
        response.raise_for_status()
        rows = response.json()
    path = "data/active_clients.csv"
    write_csv(path, rows, CLIENT_COLUMNS)
    print(f"Active clients data saved to {path}")


if __name__ == "__main__":
    main()
