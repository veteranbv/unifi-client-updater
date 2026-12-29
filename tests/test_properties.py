"""Property-based invariants for unifi-client-updater parsers, validators, and reconciler.

Uses a deterministic CI profile by default (`derandomize=True`, `database=None`,
`deadline=None`, `print_blob=True`, `max_examples=100`). Weekly exploration runs
override the seed via `--hypothesis-seed` and `HYPOTHESIS_PROFILE=explore`.
"""

import copy
import csv
import ipaddress
import os
import re
import tempfile
from pathlib import Path

import hypothesis
import hypothesis.core as hypothesis_core
from hypothesis import example, given
from hypothesis import strategies as st

import forget_devices_unifi
import get_unifi_devices
import update_clients
from unifi import (
    client_body,
    normalize_mac,
    parse_session_cookie,
    redact_secrets,
    validate_ip,
    validate_site,
    validate_url,
    write_csv,
)

_DEFAULT_CI_EXAMPLES = int(os.environ.get("HYPOTHESIS_MAX_EXAMPLES", "100"))
_DEFAULT_EXPLORE_EXAMPLES = int(os.environ.get("HYPOTHESIS_MAX_EXAMPLES", "500"))
_EXPLORE_MODE = (
    getattr(hypothesis_core, "global_force_seed", None) is not None
    or os.environ.get("HYPOTHESIS_PROFILE") == "explore"
)

hypothesis.settings.register_profile(
    "ci",
    derandomize=True,
    database=None,
    deadline=None,
    print_blob=True,
    max_examples=_DEFAULT_CI_EXAMPLES,
)
hypothesis.settings.register_profile(
    "explore",
    derandomize=False,
    database=None,
    deadline=None,
    print_blob=True,
    max_examples=_DEFAULT_EXPLORE_EXAMPLES,
)
hypothesis.settings.load_profile("explore" if _EXPLORE_MODE else "ci")

_CANONICAL_MAC_RE = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$")
_ASCII_WS = st.text(alphabet=" \t", max_size=3)
_MAC_OCTETS = st.lists(st.integers(min_value=0, max_value=255), min_size=6, max_size=6)
_MAC_STYLE = st.sampled_from(["colon", "hyphen", "dot", "bare"])
_CASE_STYLE = st.sampled_from(["lower", "upper", "mixed"])

_SAFE_TEXT = st.text(
    alphabet=st.characters(
        blacklist_categories=("Cs",),
        blacklist_characters=("\x00", "\r", "\n"),
    ),
    max_size=24,
)
_NONEMPTY_NAME = st.builds(
    lambda left, core, right: f"{left}{core}{right}",
    _ASCII_WS,
    st.text(
        alphabet=st.characters(
            min_codepoint=33,
            max_codepoint=126,
            blacklist_characters=("\r", "\n"),
        ),
        min_size=1,
        max_size=16,
    ),
    _ASCII_WS,
)
_SAFE_CSV_KEY = st.text(
    alphabet="abcdefghijklmnopqrstuvwxyz0123456789_-",
    min_size=1,
    max_size=12,
)
_SAFE_CSV_VAL = st.text(
    alphabet=st.characters(
        blacklist_categories=("Cs", "Cc"),
    ),
    max_size=20,
)
_VALID_SITE = st.text(
    alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-",
    min_size=1,
    max_size=20,
).filter(lambda s: s not in (".", ".."))
_COOKIE_TOKEN = st.text(
    alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-=+/",
    min_size=1,
    max_size=32,
)


def _format_mac(octets, style, case_style, pad_left="", pad_right=""):
    hex_pairs = [f"{b:02x}" for b in octets]
    if style == "colon":
        raw = ":".join(hex_pairs)
    elif style == "hyphen":
        raw = "-".join(hex_pairs)
    elif style == "dot":
        raw = ".".join("".join(hex_pairs[i : i + 2]) for i in range(0, 6, 2))
    else:
        raw = "".join(hex_pairs)

    if case_style == "upper":
        raw = raw.upper()
    elif case_style == "mixed":
        raw = "".join(ch.upper() if idx % 2 else ch.lower() for idx, ch in enumerate(raw))
    return f"{pad_left}{raw}{pad_right}"


# ---------------------------------------------------------------------------
# 1. MAC address normalization invariants
# ---------------------------------------------------------------------------


@example(octets=[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF], style="hyphen", case_style="upper", pad_left=" ", pad_right=" ")
@example(octets=[0x02, 0x11, 0x22, 0x33, 0x44, 0x55], style="dot", case_style="mixed", pad_left="", pad_right="")
@example(octets=[0x00, 0x11, 0x22, 0x33, 0x44, 0x55], style="bare", case_style="upper", pad_left="\t", pad_right="")
@given(
    octets=_MAC_OCTETS,
    style=_MAC_STYLE,
    case_style=_CASE_STYLE,
    pad_left=_ASCII_WS,
    pad_right=_ASCII_WS,
)
def test_normalize_mac_format_invariance_and_idempotency(
    octets, style, case_style, pad_left, pad_right
):
    expected = ":".join(f"{b:02x}" for b in octets)
    formatted = _format_mac(octets, style, case_style, pad_left, pad_right)
    normalized = normalize_mac(formatted)
    assert normalized == expected
    assert _CANONICAL_MAC_RE.fullmatch(normalized) is not None
    assert normalize_mac(normalized) == normalized


@example(raw="")
@example(raw="aa:bb-cc:dd:ee:ff")
@example(raw="00:11:22:33:44:zz")
@example(raw="\u0660\u0660:\u0660\u0660:\u0660\u0660:\u0660\u0660:\u0660\u0660:\u0660\u0660")
@given(raw=st.text(max_size=40))
def test_normalize_mac_crash_freedom_and_strict_rejection(raw):
    try:
        normalized = normalize_mac(raw)
    except ValueError:
        return
    assert _CANONICAL_MAC_RE.fullmatch(normalized) is not None
    assert normalize_mac(normalized) == normalized
    stripped = raw.strip()
    assert not (":" in stripped and "-" in stripped)


# ---------------------------------------------------------------------------
# 2. IPv4 validation invariants
# ---------------------------------------------------------------------------


@example(ip=ipaddress.IPv4Address("192.0.2.10"), pad_left=" ", pad_right="  ")
@given(ip=st.ip_addresses(v=4), pad_left=_ASCII_WS, pad_right=_ASCII_WS)
def test_validate_ip_round_trips_valid_ipv4(ip, pad_left, pad_right):
    padded = f"{pad_left}{ip}{pad_right}"
    normalized = validate_ip(padded)
    assert normalized == str(ip)
    assert validate_ip(normalized) == normalized


@example(raw="")
@example(raw="   ")
@example(raw="192.0.2.1/24")
@example(raw="2001:db8::1")
@example(raw="192.0.2.999")
@given(raw=st.one_of(st.none(), st.text(max_size=40)))
def test_validate_ip_crash_freedom_and_strict_rejection(raw):
    try:
        result = validate_ip(raw)
    except ValueError:
        return
    if result == "":
        assert raw is None or raw.strip() == ""
    else:
        assert str(ipaddress.IPv4Address(result)) == result
        assert validate_ip(result) == result


# ---------------------------------------------------------------------------
# 3. URL and site validation invariants
# ---------------------------------------------------------------------------


@example(scheme="https", host=ipaddress.IPv4Address("192.0.2.1"), port=8443, slashes=3)
@example(scheme="http", host=ipaddress.IPv4Address("198.51.100.5"), port=None, slashes=0)
@given(
    scheme=st.sampled_from(["http", "https"]),
    host=st.ip_addresses(v=4),
    port=st.one_of(st.none(), st.integers(min_value=1, max_value=65535)),
    slashes=st.integers(min_value=0, max_value=4),
)
def test_validate_url_normalization_is_idempotent(scheme, host, port, slashes):
    port_part = f":{port}" if port is not None else ""
    raw = f"{scheme}://{host}{port_part}" + ("/" * slashes)
    normalized, parsed_host = validate_url(raw)
    assert parsed_host == str(host)
    assert not normalized.endswith("/")
    assert validate_url(normalized) == (normalized, parsed_host)


@example(bad_url="//192.0.2.1")
@example(bad_url="ftp://192.0.2.1")
@example(bad_url="https://user:pass@192.0.2.1")
@example(bad_url="https://192.0.2.1?x=1")
@example(bad_url="https://192.0.2.1#frag")
@example(bad_url="https://192.0.2.1:")
@example(bad_url="https://192.0.2.1:0")
@given(
    bad_url=st.one_of(
        st.just("//192.0.2.1"),
        st.builds(lambda s, h: f"{s}://{h}", st.sampled_from(["ftp", "file", "javascript"]), st.ip_addresses(v=4)),
        st.builds(lambda u, p, h: f"https://{u}:{p}@{h}", _SAFE_CSV_KEY, _SAFE_CSV_KEY, st.ip_addresses(v=4)),
        st.builds(lambda h, q: f"https://{h}?{q}=1", st.ip_addresses(v=4), _SAFE_CSV_KEY),
        st.builds(lambda h, f: f"https://{h}#{f}", st.ip_addresses(v=4), _SAFE_CSV_KEY),
    )
)
def test_validate_url_rejects_bad_scheme_userinfo_and_query(bad_url):
    try:
        validate_url(bad_url)
    except ValueError:
        return
    raise AssertionError(f"Expected validate_url to reject {bad_url!r}")


@example(site="default")
@example(site="../admin")
@example(site="default/other")
@example(site=".")
@example(site="..")
@given(site=st.one_of(_VALID_SITE, st.text(max_size=24)))
def test_validate_site_rejects_traversal_and_is_idempotent(site):
    try:
        cleaned = validate_site(site)
    except ValueError:
        return
    assert "/" not in cleaned and "\\" not in cleaned
    assert cleaned not in ("", ".", "..")
    assert validate_site(cleaned) == cleaned


# ---------------------------------------------------------------------------
# 4. Session cookie parsing invariants
# ---------------------------------------------------------------------------


@example(token="abc=def=", with_prefix=True, pad_left=" ", pad_right=" ")
@example(token="abc=def=", with_prefix=False, pad_left="", pad_right="")
@given(
    token=_COOKIE_TOKEN,
    with_prefix=st.booleans(),
    pad_left=_ASCII_WS,
    pad_right=_ASCII_WS,
)
def test_parse_session_cookie_preserves_equals_with_or_without_prefix(
    token, with_prefix, pad_left, pad_right
):
    raw = f"{pad_left}{'TOKEN=' if with_prefix else ''}{token}{pad_right}"
    parsed = parse_session_cookie(raw)
    if with_prefix or not token.startswith("TOKEN="):
        assert parsed == token
    assert parse_session_cookie(f"TOKEN={parsed}") == parsed


@example(bad="TOKEN=")
@example(bad="   ")
@example(bad="TOKEN=abc; Path=/")
@example(bad="TOKEN=abc\r\nX-Test: 1")
@given(
    bad=st.one_of(
        st.sampled_from(["", "   ", "TOKEN=", "  TOKEN=  "]),
        st.builds(lambda a, b: f"TOKEN={a};{b}", _COOKIE_TOKEN, _COOKIE_TOKEN),
        st.builds(lambda a, b: f"TOKEN={a}\n{b}", _COOKIE_TOKEN, _COOKIE_TOKEN),
        st.builds(lambda a, b: f"TOKEN={a} {b}", _COOKIE_TOKEN, _COOKIE_TOKEN),
    )
)
def test_parse_session_cookie_rejects_empty_and_delimited_values(bad):
    try:
        parse_session_cookie(bad)
    except ValueError:
        return
    raise AssertionError(f"Expected parse_session_cookie to reject {bad!r}")


# ---------------------------------------------------------------------------
# 5. Client body schema coherence invariants
# ---------------------------------------------------------------------------


@example(name="cam", fixed_ip="   ", local_dns="  ", note="\t", octets=[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF], mac_style="hyphen")
@example(name="  cam  ", fixed_ip="192.0.2.8", local_dns="cam.example", note="front", octets=[0x02, 0x00, 0x00, 0x00, 0x00, 0x01], mac_style="colon")
@given(
    name=_NONEMPTY_NAME,
    fixed_ip=st.one_of(st.none(), _ASCII_WS, st.ip_addresses(v=4).map(str)),
    local_dns=st.one_of(st.none(), _ASCII_WS, _SAFE_TEXT),
    note=st.one_of(st.none(), _ASCII_WS, _SAFE_TEXT),
    octets=_MAC_OCTETS,
    mac_style=_MAC_STYLE,
)
def test_client_body_flag_coherence_and_create_update_parity(
    name, fixed_ip, local_dns, note, octets, mac_style
):
    mac_raw = _format_mac(octets, mac_style, "upper")
    create = client_body(name, fixed_ip, local_dns, note, mac=mac_raw)
    update = client_body(name, fixed_ip, local_dns, note)

    assert _CANONICAL_MAC_RE.fullmatch(create["mac"]) is not None
    shared = dict(create)
    del shared["mac"]
    assert shared == update

    assert update["name"] == name.strip()
    assert update["use_fixedip"] is bool(update["fixed_ip"])
    assert update["fixed_ip"] == update["fixed_ip"].strip()
    assert update["local_dns_record_enabled"] is bool(update["local_dns_record"])
    assert update["local_dns_record"] == update["local_dns_record"].strip()
    assert update["noted"] is bool(update["note"])
    assert update["note"] == update["note"].strip()


# ---------------------------------------------------------------------------
# 6. CSV export schema, round-trip, and atomic preservation invariants
# ---------------------------------------------------------------------------


@example(
    leading=["mac", "mac", "name"],
    rows=[{"mac": "02:00:00:00:00:01", "name": "caf\u00e9", "extra": "1"}],
)
@given(
    leading=st.lists(_SAFE_CSV_KEY, min_size=1, max_size=5),
    rows=st.lists(
        st.dictionaries(keys=_SAFE_CSV_KEY, values=_SAFE_CSV_VAL, max_size=5),
        min_size=0,
        max_size=6,
    ),
)
def test_write_csv_header_uniqueness_roundtrip_and_atomicity(leading, rows):
    with tempfile.TemporaryDirectory() as tmpdir:
        path = Path(tmpdir) / "export.csv"
        write_csv(path, rows, leading)

        with open(path, encoding="utf-8", newline="") as handle:
            reader = list(csv.reader(handle))

        header = reader[0]
        body = reader[1:]
        expected_leading = list(dict.fromkeys(leading))
        extra_keys = sorted({k for row in rows for k in row} - set(expected_leading))
        assert header == expected_leading + extra_keys
        assert len(header) == len(set(header))
        assert len(body) == len(rows)

        for row_dict, csv_row in zip(rows, body):
            parsed = dict(zip(header, csv_row))
            for key, value in row_dict.items():
                assert parsed[key] == value

        # Failed write must not clobber existing file or leak temporary files.
        before = path.read_bytes()
        try:
            write_csv(path, [{None: "invalid"}], leading)
        except ValueError:
            pass
        else:
            raise AssertionError("Expected write_csv to reject non-string column key")
        assert path.read_bytes() == before
        assert [p.name for p in Path(tmpdir).iterdir()] == ["export.csv"]


# ---------------------------------------------------------------------------
# 7. Reconciliation diff idempotency and MAC format invariance
# ---------------------------------------------------------------------------


_CLIENT_SPEC_ENTRY = st.tuples(
    _MAC_OCTETS,
    _MAC_STYLE,
    _CASE_STYLE,
    _NONEMPTY_NAME,
    st.one_of(st.just(""), st.ip_addresses(v=4).map(str)),
    _SAFE_TEXT,
    _SAFE_TEXT,
)


@example(
    entries=[
        ([0x02, 0x00, 0x00, 0x00, 0x00, 0x01], "hyphen", "upper", "cam-1", "192.0.2.21", "cam1.example", "front"),
        ([0x02, 0x00, 0x00, 0x00, 0x00, 0x02], "dot", "mixed", "cam-2", "", "", ""),
    ],
    seed_existing=[True, False],
    seed_drifted=[False, False],
)
@given(
    entries=st.lists(_CLIENT_SPEC_ENTRY, min_size=1, max_size=5, unique_by=lambda item: tuple(item[0])),
    seed_existing=st.lists(st.booleans(), min_size=5, max_size=5),
    seed_drifted=st.lists(st.booleans(), min_size=5, max_size=5),
)
def test_reconciliation_plan_idempotency_and_mac_invariance(
    entries, seed_existing, seed_drifted
):
    raw_rows_variant = []
    raw_rows_canonical = []
    remote_by_mac = {
        "02:ff:ff:ff:ff:fe": {
            "_id": "unmanaged-1",
            "mac": "02:ff:ff:ff:ff:fe",
            "name": "unmanaged-device",
            "use_fixedip": False,
            "fixed_ip": "",
            "local_dns_record_enabled": False,
            "local_dns_record": "",
            "noted": False,
            "note": "",
        }
    }

    for idx, (octets, style, case_style, name, ip_str, dns, note) in enumerate(entries):
        canonical_mac = ":".join(f"{b:02x}" for b in octets)
        variant_mac = _format_mac(octets, style, case_style, " ", " ")
        raw_rows_variant.append(
            {
                "mac_address": variant_mac,
                "name": name,
                "fixed_ip": ip_str,
                "local_dns": dns,
                "note": note,
            }
        )
        raw_rows_canonical.append(
            {
                "mac_address": canonical_mac,
                "name": name,
                "fixed_ip": ip_str,
                "local_dns": dns,
                "note": note,
            }
        )
        if seed_existing[idx]:
            if seed_drifted[idx]:
                remote_by_mac[canonical_mac] = {
                    "_id": f"existing-{idx}",
                    "mac": canonical_mac.upper(),
                    "name": name.strip() + "-old",
                    "use_fixedip": False,
                    "fixed_ip": "",
                    "local_dns_record_enabled": False,
                    "local_dns_record": "",
                    "noted": False,
                    "note": "",
                }
            else:
                body = client_body(name, ip_str, dns, note)
                remote_by_mac[canonical_mac] = {
                    "_id": f"existing-{idx}",
                    "mac": canonical_mac,
                    **body,
                }

    specs_variant = update_clients.parse_client_rows(raw_rows_variant)
    specs_canonical = update_clients.parse_client_rows(raw_rows_canonical)
    existing_snapshot = list(remote_by_mac.values())

    plan_variant = update_clients.plan_client_updates(specs_variant, existing_snapshot)
    plan_canonical = update_clients.plan_client_updates(specs_canonical, existing_snapshot)
    assert plan_variant == plan_canonical

    # Simulate applying plan_variant to remote state.
    next_id = 100
    for action in plan_variant:
        if action.kind == "noop":
            continue
        if action.kind == "update":
            assert action.mac in remote_by_mac
            assert action.client_id == remote_by_mac[action.mac]["_id"]
            remote_by_mac[action.mac].update(action.body)
        elif action.kind == "create":
            assert action.mac not in remote_by_mac
            remote_by_mac[action.mac] = {"_id": f"created-{next_id}", **action.body}
            next_id += 1

    # Unmanaged remote client must survive untouched.
    assert remote_by_mac["02:ff:ff:ff:ff:fe"]["name"] == "unmanaged-device"

    # Re-planning after apply must be 100% noops (idempotency).
    plan_after = update_clients.plan_client_updates(specs_variant, list(remote_by_mac.values()))
    assert all(action.kind == "noop" for action in plan_after)


# ---------------------------------------------------------------------------
# 8. Pre-flight duplicate MAC detection and forget deduplication
# ---------------------------------------------------------------------------


@example(octets=[0x02, 0x00, 0x00, 0x00, 0x00, 0x01], style1="colon", style2="hyphen")
@given(
    octets=_MAC_OCTETS,
    style1=_MAC_STYLE,
    style2=_MAC_STYLE,
)
def test_preflight_csv_rejects_normalized_duplicates_and_forget_dedups(
    octets, style1, style2
):
    mac1 = _format_mac(octets, style1, "lower")
    mac2 = _format_mac(octets, style2, "upper")

    try:
        update_clients.parse_client_rows(
            [
                {"mac_address": mac1, "name": "first"},
                {"mac_address": mac2, "name": "second"},
            ],
            fieldnames=["mac_address", "name"],
        )
    except ValueError:
        pass
    else:
        raise AssertionError(f"Expected duplicate MAC rejection for {mac1!r} and {mac2!r}")

    deduped = forget_devices_unifi.parse_forget_macs(
        [{"mac_address": mac1}, {"mac_address": mac2}],
        fieldnames=["mac_address"],
    )
    assert deduped == [normalize_mac(mac1)]


# ---------------------------------------------------------------------------
# 9. Secret redaction completeness and idempotency
# ---------------------------------------------------------------------------


_SECRET_TOKEN = st.text(
    alphabet=st.characters(
        min_codepoint=33,
        max_codepoint=126,
        blacklist_characters=("\r", "\n"),
    ),
    min_size=6,
    max_size=24,
).filter(lambda s: s not in "[REDACTED]" and "[REDACTED]" not in s)


@example(secret="00000/", prefix="", suffix="")
@example(secret="tok+en(1)[$]^\\*", prefix="err=", suffix=" end")
@example(secret="my-secret-cookie", prefix="Cookie: TOKEN=", suffix="\nX-Csrf-Token: my-secret-cookie")
@given(
    secret=_SECRET_TOKEN,
    prefix=_SAFE_TEXT,
    suffix=_SAFE_TEXT,
)
def test_redact_secrets_completeness_and_idempotency(secret, prefix, suffix):
    payload = (
        f"{prefix}{secret}{suffix} "
        f"TOKEN={secret} "
        f"X-Csrf-Token: {secret}\n"
        f"https://admin:{secret}@192.0.2.1/api"
    )
    redacted = redact_secrets(payload, secrets=(secret,))
    assert secret not in redacted
    assert redact_secrets(redacted, secrets=(secret,)) == redacted


# ---------------------------------------------------------------------------
# 10. Device flattening purity and leaf preservation
# ---------------------------------------------------------------------------


_FLAT_KEY = st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_", min_size=1, max_size=8)
_LEAF_VAL = st.one_of(st.integers(-1000, 1000), st.booleans(), _SAFE_CSV_VAL)
_NESTED_DEVICE = st.dictionaries(
    keys=_FLAT_KEY,
    values=st.one_of(
        _LEAF_VAL,
        st.dictionaries(keys=_FLAT_KEY, values=_LEAF_VAL, min_size=1, max_size=3),
    ),
    max_size=5,
)


@example(device={"mac": "02:00:00:00:00:01", "sys_stats": {"cpu": "5", "mem": "20"}})
@given(device=_NESTED_DEVICE)
def test_flatten_device_preserves_leaf_values_without_mutation(device):
    original = copy.deepcopy(device)
    flat = get_unifi_devices.flatten_device(device)
    assert device == original
    assert all(not isinstance(v, dict) for v in flat.values())
    for key, value in device.items():
        if isinstance(value, dict):
            for sub_key, sub_val in value.items():
                assert flat[f"{key}.{sub_key}"] == sub_val
        else:
            assert flat[key] == value


@given(width=st.integers(2, 5), cells=st.integers(1, 9))
@example(width=5, cells=2)
@example(width=5, cells=6)
def test_csv_width_matches_header(width, cells):
    header = ",".join(update_clients.CSV_COLUMNS[:width])
    data = ",".join((["020000000001", "name"] + [""] * 7)[:cells])
    for parse in (update_clients.parse_client_rows, forget_devices_unifi.parse_forget_macs):
        reader = csv.DictReader([header, data])
        try:
            rows = parse(reader, reader.fieldnames)
        except ValueError as exc:
            assert cells != width and "Row 1:" in str(exc)
        else:
            assert cells == width and len(rows) == 1


@given(value=st.one_of(st.text(), st.from_regex(r"[A-Za-z0-9_-]+", fullmatch=True)))
@example(value="../cmd/stamgr")
def test_client_id_is_one_segment(value):
    valid = bool(value) and value.isascii() and all(c.isalnum() or c in "_-" for c in value)
    try:
        result = update_clients.validate_client_id(value)
    except ValueError:
        assert not valid
    else:
        assert valid and result == value
