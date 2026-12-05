from unifi import CLIENT_COLUMNS, connect, write_csv


def main():
    controller = connect()
    response = controller.session.get(
        controller.network_v2("clients/active"),
        params={
            "includeTrafficUsage": "true",
            "includeUnifiDevices": "true",
        },
    )
    response.raise_for_status()
    path = "data/active_clients.csv"
    write_csv(path, response.json(), CLIENT_COLUMNS)
    print(f"Active clients data saved to {path}")


if __name__ == "__main__":
    main()
