import csv

from unifi import client_body, connect


def main():
    controller = connect()
    response = controller.session.get(controller.network_api("stat/sta"))
    response.raise_for_status()
    existing_clients = response.json()["data"]

    with open("data/client_list.csv", newline="") as csv_file:
        for row in csv.DictReader(csv_file):
            mac_address = row["mac_address"]
            name = row["name"]
            fixed_ip = row.get("fixed_ip")
            local_dns = row.get("local_dns")
            note = row.get("note")
            client = next((item for item in existing_clients if item["mac"] == mac_address), None)
            if client:
                body = client_body(name, fixed_ip, local_dns, note)
                response = controller.session.put(
                    controller.network_api(f"rest/user/{client['_id']}"),
                    json=body,
                )
            else:
                body = client_body(name, fixed_ip, local_dns, note, mac=mac_address)
                response = controller.session.post(
                    controller.network_api("rest/user"),
                    json=body,
                )
            response.raise_for_status()


if __name__ == "__main__":
    main()
