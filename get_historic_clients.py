from unifi import CLIENT_COLUMNS, connect, write_csv


def main():
    with connect() as controller:
        response = controller.get(
            controller.network_v2("clients/history"),
            params={
                "onlyNonBlocked": "true",
                "includeUnifiDevices": "true",
                "withinHours": "0",
            },
        )
        response.raise_for_status()
        rows = response.json()
    path = "data/historic_clients.csv"
    write_csv(path, rows, CLIENT_COLUMNS)
    print(f"Historic clients data saved to {path}")


if __name__ == "__main__":
    main()
