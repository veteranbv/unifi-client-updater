import random

import requests

from unifi import connect


def generate_random_mac():
    mac = [0x00, 0x16, 0x3e,
           random.randint(0x00, 0x7f),
           random.randint(0x00, 0xff),
           random.randint(0x00, 0xff)]
    return ':'.join(map(lambda x: "%02x" % x, mac))


def main():
    controller = connect()
    print("Testing UDM SE connectivity...")
    try:
        response = controller.session.get(controller.url)
        response.raise_for_status()
        print("UDM SE is reachable.")
    except requests.exceptions.RequestException as e:
        print("Error: Failed to connect to UDM SE.")
        print(str(e))
        exit(1)

    print("Testing API endpoints...")

    self_url = controller.network_api("self")
    response = controller.session.get(self_url)
    if response.status_code == 200:
        print("/self endpoint is accessible.")
    else:
        print("/self endpoint test failed.")
        print("Status Code:", response.status_code)
        print("Response:", response.text)

    sta_url = controller.network_api("stat/sta")
    response = controller.session.get(sta_url)
    if response.status_code == 200:
        print("/stat/sta endpoint is accessible.")
    else:
        print("/stat/sta endpoint test failed.")
        print("Status Code:", response.status_code)
        print("Response:", response.text)

    user_url = controller.network_api("rest/user")
    random_mac = generate_random_mac()
    test_data = {
        "mac": random_mac,
        "name": "testytest",
        "use_fixedip": False,
        "local_dns_record_enabled": False,
    }
    response = controller.session.post(user_url, json=test_data)
    if response.status_code == 200:
        print("/rest/user endpoint is accessible.")
    else:
        print("/rest/user endpoint test failed.")
        print("Status Code:", response.status_code)
        print("Response:", response.text)

    if response.status_code == 200:
        client_mac = test_data["mac"]
        forget_url = controller.network_api("cmd/stamgr")
        forget_data = {
            "cmd": "forget-sta",
            "macs": [client_mac],
        }
        response = controller.session.post(forget_url, json=forget_data)
        if response.status_code == 200:
            print(f"Test client {client_mac} successfully forgotten.")
        else:
            print(f"Error forgetting test client {client_mac}: {response.text}")


if __name__ == "__main__":
    main()
