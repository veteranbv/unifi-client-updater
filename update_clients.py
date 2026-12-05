import csv

from unifi import connect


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
                update_data = {
                    "name": name,
                    "use_fixedip": bool(fixed_ip),
                    "fixed_ip": fixed_ip if fixed_ip else "",
                    "local_dns_record_enabled": bool(local_dns),
                    "local_dns_record": local_dns if local_dns else "",
                    "noted": bool(note),
                    "note": note if note else "",
                }
                response = controller.session.put(
                    controller.network_api(f"rest/user/{client['_id']}"),
                    json=update_data,
                )
                response.raise_for_status()
            else:
                create_data = {
                    "mac": mac_address,
                    "name": name,
                    "use_fixedip": bool(fixed_ip),
                    "fixed_ip": fixed_ip if fixed_ip else "",
                    "local_dns_record_enabled": bool(local_dns),
                    "local_dns_record": local_dns if local_dns else "",
                    "noted": bool(note),
                    "note": note if note else "",
                }
                response = controller.session.post(
                    controller.network_api("rest/user"),
                    json=create_data,
                )
                response.raise_for_status()


if __name__ == "__main__":
    main()
