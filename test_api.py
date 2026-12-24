import random
import sys

import requests

from unifi import UniFiError, UniFiRedirectError, UniFiRefusedError, client_body, connect


def generate_random_mac():
    mac = [
        0x00,
        0x16,
        0x3E,
        random.randint(0x00, 0x7F),
        random.randint(0x00, 0xFF),
        random.randint(0x00, 0xFF),
    ]
    return ":".join(f"{octet:02x}" for octet in mac)


def main():
    all_ok = True
    with connect() as controller:
        print("Testing UDM SE connectivity...")
        try:
            response = controller.get(controller.url)
            response.raise_for_status()
            print("UDM SE is reachable.")
        except UniFiRedirectError:
            # The start page may redirect. The API calls below must not.
            print("UDM SE is reachable.")
        except (requests.exceptions.RequestException, UniFiError) as exc:
            print("Error: Failed to connect to UDM SE.")
            print(controller.redact(str(exc)))
            sys.exit(1)

        print("Testing API endpoints...")

        self_url = controller.network_api("self")
        response = controller.get(self_url)
        if response.status_code == 200:
            print("/self endpoint is accessible.")
        else:
            all_ok = False
            print("/self endpoint test failed.")
            print("Status Code:", response.status_code)
            print("Response:", controller.redact(response.text))

        sta_url = controller.network_api("stat/sta")
        response = controller.get(sta_url)
        if response.status_code == 200:
            print("/stat/sta endpoint is accessible.")
        else:
            all_ok = False
            print("/stat/sta endpoint test failed.")
            print("Status Code:", response.status_code)
            print("Response:", controller.redact(response.text))

        user_url = controller.network_api("rest/user")
        random_mac = generate_random_mac()
        test_data = client_body("testytest", None, None, None, mac=random_mac)
        created_mac = None
        try:
            response = controller.post(user_url, json=test_data)
            if response.status_code == 200:
                created_mac = test_data["mac"]
                print("/rest/user endpoint is accessible.")
            else:
                all_ok = False
                print("/rest/user endpoint test failed.")
                print("Status Code:", response.status_code)
                print("Response:", controller.redact(response.text))
        finally:
            if created_mac is not None:
                forget_url = controller.network_api("cmd/stamgr")
                forget_data = {
                    "cmd": "forget-sta",
                    "macs": [created_mac],
                }
                try:
                    cleanup = controller.post(forget_url, json=forget_data)
                    forgotten = cleanup.status_code == 200
                    reason = controller.redact(cleanup.text)
                except UniFiRefusedError as exc:
                    forgotten = False
                    reason = str(exc)
                if forgotten:
                    print(f"Test client {created_mac} successfully forgotten.")
                else:
                    all_ok = False
                    print(f"Error forgetting test client {created_mac}: {reason}")

    if not all_ok:
        sys.exit(1)


if __name__ == "__main__":
    main()
