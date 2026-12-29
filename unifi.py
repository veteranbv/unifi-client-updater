import csv
import ipaddress
import os
import re
import tempfile
import time
from pathlib import Path
from urllib.parse import urljoin, urlparse, urlsplit

import requests
from dotenv import load_dotenv

DEFAULT_TIMEOUT = 30.0
DEFAULT_MAX_RETRIES = 2
IDEMPOTENT_METHODS = frozenset({"GET", "PUT", "HEAD", "OPTIONS"})
RETRYABLE_STATUS_CODES = frozenset({429, 502, 503, 504})
AUTH_FAILURE_STATUS_CODES = frozenset({401, 403})

CLIENT_COLUMNS = ["mac", "name", "fixed_ip", "use_fixedip", "ip"]

_REDACTED = "[REDACTED]"
_SITE_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_MAC_COLON_RE = re.compile(r"^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$")
_MAC_HYPHEN_RE = re.compile(r"^[0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5}$")
_MAC_DOT_RE = re.compile(r"^[0-9a-fA-F]{4}(?:\.[0-9a-fA-F]{4}){2}$")
_MAC_BARE_RE = re.compile(r"^[0-9a-fA-F]{12}$")
_CONTROL_OR_WS_RE = re.compile(r"[\x00-\x1f\x7f\s]")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

_TOKEN_ASSIGN_RE = re.compile(r"\bTOKEN=[^\s;,'\"&]+")
_HEADER_SECRET_RE = re.compile(
    r"(?i)\b(X-Csrf-Token|Cookie|Set-Cookie|Authorization)(\s*[:=]\s*)[^\r\n]+"
)
_URL_USERINFO_RE = re.compile(r"(https?://)[^/\s]+@")


class UniFiError(RuntimeError):
    """Base error for UniFi client operations."""


class UniFiAuthError(UniFiError):
    """Raised when the controller rejects the session cookie or CSRF token."""


class UniFiRefusedError(UniFiError):
    """The controller answered HTTP 2xx but refused the request."""


class UniFiRedirectError(UniFiError):
    """The address redirects, so the request did not reach the API."""


def normalize_mac(value):
    """Validate and normalize a MAC address to lowercase colon-separated form."""
    if not isinstance(value, str):
        raise ValueError("MAC address must be a string")
    cleaned = value.strip()
    if _MAC_COLON_RE.fullmatch(cleaned):
        raw = cleaned.replace(":", "")
    elif _MAC_HYPHEN_RE.fullmatch(cleaned):
        raw = cleaned.replace("-", "")
    elif _MAC_DOT_RE.fullmatch(cleaned):
        raw = cleaned.replace(".", "")
    elif _MAC_BARE_RE.fullmatch(cleaned):
        raw = cleaned
    else:
        raise ValueError(f"Invalid MAC address: {value!r}")
    lowered = raw.lower()
    return ":".join(lowered[i : i + 2] for i in range(0, 12, 2))


def validate_ip(value):
    """Validate an optional IPv4 address string; return '' when blank or None."""
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError("IP address must be a string or None")
    cleaned = value.strip()
    if not cleaned:
        return ""
    if not cleaned.isascii():
        raise ValueError(f"Invalid IPv4 address: {value!r}")
    try:
        parsed = ipaddress.IPv4Address(cleaned)
    except ipaddress.AddressValueError as exc:
        raise ValueError(f"Invalid IPv4 address: {value!r}") from exc
    return str(parsed)


def validate_url(value):
    """Validate a controller base URL and return (normalized_url, hostname)."""
    if not isinstance(value, str):
        raise ValueError("UDM_URL must be a string")
    cleaned = value.strip()
    if not cleaned or _CONTROL_OR_WS_RE.search(cleaned):
        raise ValueError("UDM_URL must be a valid http or https URL without whitespace")
    url = cleaned.rstrip("/")
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("UDM_URL must use http or https scheme")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("UDM_URL must not embed credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("UDM_URL must not contain a query string or fragment")
    host = parsed.hostname
    if not host:
        raise ValueError("UDM_URL must include a host")
    if parsed.netloc.endswith(":"):
        raise ValueError("UDM_URL must not end with an empty port")
    port = parsed.port
    if port is not None and port == 0:
        raise ValueError("UDM_URL port must be between 1 and 65535")
    return url, host


def validate_site(value):
    """Validate a UniFi site slug as a single safe URL path segment."""
    if not isinstance(value, str):
        raise ValueError("UDM_SITE must be a string")
    cleaned = value.strip()
    if not cleaned or cleaned in (".", "..") or not _SITE_RE.fullmatch(cleaned):
        raise ValueError("UDM_SITE must be a valid single path segment")
    return cleaned


def parse_session_cookie(value):
    """Extract and validate the TOKEN cookie value from SESSION_COOKIE."""
    if not isinstance(value, str):
        raise ValueError("SESSION_COOKIE must be a string")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("SESSION_COOKIE must not be empty")
    if _CONTROL_OR_WS_RE.search(cleaned) or ";" in cleaned:
        raise ValueError("SESSION_COOKIE contains invalid control characters, whitespace, or ';'")
    if cleaned.startswith("TOKEN="):
        cleaned = cleaned[len("TOKEN=") :]
    if not cleaned:
        raise ValueError("SESSION_COOKIE must include a non-empty TOKEN value")
    return cleaned


def validate_csrf_token(value):
    """Validate CSRF_TOKEN is non-empty and free of HTTP header control chars."""
    if not isinstance(value, str):
        raise ValueError("CSRF_TOKEN must be a string")
    cleaned = value.strip()
    if not cleaned or _CONTROL_RE.search(cleaned):
        raise ValueError("CSRF_TOKEN must be non-empty and free of control characters")
    return cleaned


def redact_secrets(text, secrets=()):
    """Redact credentials, cookies, CSRF headers, and explicit secret values."""
    result = text if isinstance(text, str) else str(text)
    tokens = sorted(
        {s for s in secrets if isinstance(s, str) and s},
        key=len,
        reverse=True,
    )
    literal_pattern = None
    if tokens:
        branches = []
        marker_added = False
        for token in tokens:
            if not marker_added and len(_REDACTED) >= len(token):
                branches.append(re.escape(_REDACTED))
                marker_added = True
            branches.append(re.escape(token))
        if not marker_added:
            branches.append(re.escape(_REDACTED))
        literal_pattern = re.compile("|".join(branches))

    for _ in range(3):
        updated = result
        if literal_pattern is not None:
            updated = literal_pattern.sub(_REDACTED, updated)
        updated = _URL_USERINFO_RE.sub(rf"\1{_REDACTED}@", updated)
        updated = _HEADER_SECRET_RE.sub(rf"\1\2{_REDACTED}", updated)
        updated = _TOKEN_ASSIGN_RE.sub(f"TOKEN={_REDACTED}", updated)
        if updated == result:
            break
        result = updated
    return result


def redirect_target(url, response):
    """Return where a redirect points: scheme, host and port only."""
    try:
        parts = urlsplit(urljoin(url, response.headers.get("Location", "")))
        host = f"[{parts.hostname}]" if ":" in (parts.hostname or "") else parts.hostname
        port = f":{parts.port}" if parts.port else ""
    except ValueError:
        return "an address that could not be read"
    return f"{parts.scheme}://{host}{port}"


def refusal_reason(response):
    """Return why the controller refused, or None. It can refuse with HTTP 200."""
    try:
        payload = response.json()
    except ValueError:
        return None
    meta = payload.get("meta") if isinstance(payload, dict) else None
    if not isinstance(meta, dict) or meta.get("rc") != "error":
        return None
    reason = meta.get("msg")
    return reason if isinstance(reason, str) and reason else "no reason given"


class Controller:
    def __init__(
        self,
        url,
        site,
        session,
        *,
        secrets=(),
        timeout=DEFAULT_TIMEOUT,
        max_retries=DEFAULT_MAX_RETRIES,
        sleep_fn=time.sleep,
    ):
        if timeout is not None and timeout <= 0:
            raise ValueError("timeout must be positive")
        if max_retries < 0:
            raise ValueError("max_retries must be non-negative")
        self.url = url
        self.site = site
        self.session = session
        self._secrets = tuple(s for s in secrets if isinstance(s, str) and s)
        self.timeout = timeout
        self.max_retries = max_retries
        self._sleep_fn = sleep_fn
        self._closed = False
        self._auth_state = "authenticated"

    @property
    def closed(self):
        return self._closed

    @property
    def auth_state(self):
        return self._auth_state

    def __repr__(self):
        return (
            f"Controller(url={self.redact(self.url)!r}, site={self.site!r}, "
            f"auth_state={self._auth_state!r}, closed={self._closed!r})"
        )

    def __enter__(self):
        if self._closed:
            raise RuntimeError("Cannot enter a closed Controller")
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def _clear_credentials(self):
        self.session.headers.pop("X-Csrf-Token", None)
        self.session.cookies.clear()

    def close(self):
        if self._closed:
            return
        self._closed = True
        self._auth_state = "closed"
        self._clear_credentials()
        self.session.close()

    def _follow_renewal(self, response):
        """Use the CSRF token of a session that the controller renewed with this response.

        The cookie jar takes the new TOKEN cookie by itself, and the old CSRF token does not match it.
        """
        csrf_token = response.headers.get("X-Updated-Csrf-Token") or response.headers.get(
            "X-Csrf-Token"
        )
        renewed = {cookie.value for cookie in response.cookies if cookie.name == "TOKEN"}
        if csrf_token:
            self.session.headers["X-Csrf-Token"] = csrf_token
            renewed.add(csrf_token)
        self._secrets = tuple({*self._secrets, *renewed})

    def redact(self, text):
        return redact_secrets(text, secrets=self._secrets)

    def network_api(self, suffix):
        return f"{self.url}/proxy/network/api/s/{self.site}/{suffix}"

    def network_v2(self, suffix):
        return f"{self.url}/proxy/network/v2/api/site/{self.site}/{suffix}"

    def request(self, method, url, *, allow_retry=None, timeout=None, **kwargs):
        if self._closed:
            raise RuntimeError("Controller session is closed")
        if self._auth_state != "authenticated":
            raise UniFiAuthError(
                "Controller session is unauthorized; refresh SESSION_COOKIE and CSRF_TOKEN"
            )

        method_upper = method.upper()
        retryable = (
            method_upper in IDEMPOTENT_METHODS
            if allow_retry is None
            else bool(allow_retry)
        )
        max_attempts = (self.max_retries + 1) if retryable else 1
        effective_timeout = self.timeout if timeout is None else timeout

        for attempt in range(max_attempts):
            try:
                response = self.session.request(
                    method_upper,
                    url,
                    timeout=effective_timeout,
                    # Following a redirect can drop the body or turn a write into a read.
                    allow_redirects=False,
                    **kwargs,
                )
            except requests.exceptions.RequestException:
                if attempt + 1 < max_attempts:
                    self._sleep_fn(0.25 * (2**attempt))
                    continue
                raise

            if response.status_code in AUTH_FAILURE_STATUS_CODES:
                self._auth_state = "unauthorized"
                self._clear_credentials()
                raise UniFiAuthError(
                    f"UniFi authentication rejected (HTTP {response.status_code}) "
                    f"for {self.redact(url)}"
                )

            self._follow_renewal(response)
            if (
                response.status_code in RETRYABLE_STATUS_CODES
                and attempt + 1 < max_attempts
            ):
                self._sleep_fn(0.25 * (2**attempt))
                continue

            if 300 <= response.status_code < 400:
                raise UniFiRedirectError(
                    f"{method_upper} {self.redact(url)} was redirected to "
                    f"{self.redact(redirect_target(url, response))} "
                    f"(HTTP {response.status_code}). UDM_URL may need the new address, "
                    "or the session may have expired."
                )

            if 200 <= response.status_code < 300:
                reason = refusal_reason(response)
                if reason is not None:
                    raise UniFiRefusedError(
                        f"UniFi refused {method_upper} {self.redact(url)}: "
                        f"{self.redact(reason)}"
                    )

            return response

        raise UniFiError(f"Request attempts exhausted for {self.redact(url)}")

    def get(self, url, **kwargs):
        return self.request("GET", url, **kwargs)

    def put(self, url, **kwargs):
        return self.request("PUT", url, **kwargs)

    def post(self, url, **kwargs):
        return self.request("POST", url, **kwargs)


def cookie_domain(host):
    """Return the domain Python's cookie jar matches requests to host against.

    The jar keeps the brackets of an IPv6 address and adds .local to a name
    without a dot. A cookie stored under the plain host is then never sent.
    """
    name = f"[{host}]" if ":" in host else host
    return name if "." in name else f"{name}.local"


def connect():
    load_dotenv()
    names = ("UDM_URL", "UDM_SITE", "CSRF_TOKEN", "SESSION_COOKIE")
    values = {name: os.getenv(name) for name in names}
    missing = [name for name in names if not (values[name] and values[name].strip())]
    if missing:
        raise ValueError("Missing environment variables: " + ", ".join(missing))

    url, host = validate_url(values["UDM_URL"])
    site = validate_site(values["UDM_SITE"])
    csrf_token = validate_csrf_token(values["CSRF_TOKEN"])
    token = parse_session_cookie(values["SESSION_COOKIE"])

    session = requests.Session()
    try:
        mode = os.getenv("UNIFI_TLS_VERIFY", "true").strip().lower()
        ca_cert = os.getenv("UNIFI_CA_CERT", "").strip()
        if mode not in ("true", "insecure"):
            raise ValueError("UNIFI_TLS_VERIFY must be true or insecure")
        if ca_cert and mode == "insecure":
            raise ValueError("UNIFI_CA_CERT conflicts with insecure mode")
        session.verify = ca_cert or mode == "true"
        session.cookies.set("TOKEN", token, domain=cookie_domain(host), path="/")
        session.headers["X-Csrf-Token"] = csrf_token
    except BaseException:
        session.close()
        raise
    return Controller(
        url,
        site,
        session,
        secrets=(token, csrf_token, values["SESSION_COOKIE"].strip()),
    )


def client_body(name, fixed_ip, local_dns, note, mac=None):
    if not isinstance(name, str) or not name.strip():
        raise ValueError("Client name must be a non-empty string")
    clean_name = name.strip()
    clean_ip = validate_ip(fixed_ip)
    if local_dns is not None and not isinstance(local_dns, str):
        raise ValueError("local_dns must be a string or None")
    if note is not None and not isinstance(note, str):
        raise ValueError("note must be a string or None")
    clean_dns = local_dns.strip() if local_dns else ""
    clean_note = note.strip() if note else ""

    body = {
        "name": clean_name,
        "use_fixedip": bool(clean_ip),
        "fixed_ip": clean_ip,
        "local_dns_record_enabled": bool(clean_dns),
        "local_dns_record": clean_dns,
        "noted": bool(clean_note),
        "note": clean_note,
    }
    if mac is not None:
        body = {"mac": normalize_mac(mac), **body}
    return body


def client_update_body(name, fixed_ip, local_dns, note):
    """Build the body for an existing client. None keeps a setting, blank clears it."""
    body = client_body(name, fixed_ip, local_dns, note)
    for value, fields in (
        (fixed_ip, ("use_fixedip", "fixed_ip")),
        (local_dns, ("local_dns_record_enabled", "local_dns_record")),
        (note, ("noted", "note")),
    ):
        if value is None:
            for field in fields:
                del body[field]
    return body


def _clean_optional_str(value):
    return value.strip() if isinstance(value, str) else ""


def client_changes(existing, desired_body):
    """List (field, current, desired) for each field desired_body would change."""
    changes = []
    for field, desired in desired_body.items():
        raw = existing.get(field)
        current = bool(raw) if isinstance(desired, bool) else _clean_optional_str(raw)
        if current != desired:
            changes.append((field, current, desired))
    return tuple(changes)


def client_matches_body(existing, desired_body):
    """Return True when an existing controller client record matches desired_body."""
    return isinstance(existing, dict) and not client_changes(existing, desired_body)


def validate_csv_row(row, fieldnames, index):
    """DictReader stores overflow under None and pads missing cells with None."""
    if not isinstance(row, dict):
        raise ValueError(f"Row {index}: expected mapping")
    if None in row:
        raise ValueError(f"Row {index}: contains unexpected extra columns")
    if fieldnames is not None and any(row.get(key) is None for key in fieldnames):
        raise ValueError(f"Row {index}: too few columns, expected {len(fieldnames)}")


def write_csv(path, rows, leading):
    rows_list = list(rows)
    if not all(isinstance(col, str) for col in leading):
        raise ValueError("Leading column names must be strings")
    dedup_leading = list(dict.fromkeys(leading))
    keys = set()
    for row in rows_list:
        if not isinstance(row, dict):
            raise ValueError("Each CSV row must be a dict")
        for key in row:
            if not isinstance(key, str):
                raise ValueError(f"CSV column key must be a string, got {type(key).__name__}")
        keys.update(row.keys())
    fieldnames = dedup_leading + sorted(keys - set(dedup_leading))

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="",
            dir=str(target.parent),
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            writer = csv.DictWriter(handle, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows_list)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
        tmp_path = None
    finally:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink()
