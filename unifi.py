import csv
import os
from urllib.parse import urlparse

import requests
from dotenv import load_dotenv


class Controller:
    def __init__(self, url, site, session):
        self.url = url
        self.site = site
        self.session = session

    def network_api(self, suffix):
        return f"{self.url}/proxy/network/api/s/{self.site}/{suffix}"

    def network_v2(self, suffix):
        return f"{self.url}/proxy/network/v2/api/site/{self.site}/{suffix}"


def connect():
    load_dotenv()
    names = ("UDM_URL", "UDM_SITE", "CSRF_TOKEN", "SESSION_COOKIE")
    values = {name: os.getenv(name) for name in names}
    missing = [name for name in names if not values[name]]
    if missing:
        raise ValueError("Missing environment variables: " + ", ".join(missing))

    url = values["UDM_URL"].rstrip("/")
    host = urlparse(url).hostname
    if not host:
        raise ValueError("UDM_URL must include a host")

    token = values["SESSION_COOKIE"]
    if token.startswith("TOKEN="):
        token = token[len("TOKEN="):]

    session = requests.Session()
    session.verify = False
    session.cookies.set("TOKEN", token, domain=host, path="/")
    session.headers["X-Csrf-Token"] = values["CSRF_TOKEN"]
    return Controller(url, values["UDM_SITE"], session)


CLIENT_COLUMNS = ["mac", "name", "fixed_ip", "use_fixedip", "ip"]


def client_body(name, fixed_ip, local_dns, note, mac=None):
    body = {
        "name": name,
        "use_fixedip": bool(fixed_ip),
        "fixed_ip": fixed_ip if fixed_ip else "",
        "local_dns_record_enabled": bool(local_dns),
        "local_dns_record": local_dns if local_dns else "",
        "noted": bool(note),
        "note": note if note else "",
    }
    if mac is not None:
        body = {"mac": mac, **body}
    return body


def write_csv(path, rows, leading):
    keys = set()
    for row in rows:
        keys.update(row.keys())
    fieldnames = list(leading) + sorted(keys - set(leading))
    with open(path, "w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
