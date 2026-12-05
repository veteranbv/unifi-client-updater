import csv

from unifi import connect


def main():
    controller = connect()
    with open("data/forget_devices.csv", newline="") as csv_file:
        for row in csv.DictReader(csv_file):
            mac_address = row["mac_address"]
            response = controller.session.post(
                controller.network_api("cmd/stamgr"),
                json={"cmd": "forget-sta", "macs": [mac_address]},
            )
            if response.status_code == 200:
                print(f"Device {mac_address} successfully forgotten.")
            else:
                print(f"Error forgetting device {mac_address}: {response.text}")


if __name__ == "__main__":
    main()
