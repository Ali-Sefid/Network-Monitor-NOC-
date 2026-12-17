"""Reconcile user-imported DHCP lease snapshots by hardware address."""
import csv
import io
import ipaddress
import json
import re
import time

from . import database as db
from .discovery import parse_network, spec_label

MAX_CSV = 256_000
MAX_ROWS = 4096


def normalize_mac(raw: str) -> str | None:
    value = re.sub(r"[:-]|\.", "", raw.strip()).lower()
    if not re.fullmatch(r"[a-f0-9]{12}", value):
        return None
    return ":".join(value[i:i + 2] for i in range(0, 12, 2))


def parse_leases(raw: str, addresses: set[str]) -> list[dict]:
    reader = csv.DictReader(io.StringIO(raw.lstrip("\ufeff"), newline=""), strict=True)
    labels = {label.strip().lower(): label for label in reader.fieldnames or []}
    if not {"ip", "mac"} <= labels.keys():
        raise ValueError("CSV needs ip and mac columns. The hostname column is optional.")
    leases = {}
    for index, row in enumerate(reader, 2):
        if index > MAX_ROWS + 1:
            raise ValueError(f"CSV is limited to {MAX_ROWS} lease rows.")
        if None in row or any(value is None for value in row.values()):
            raise ValueError(f"Unexpected columns on CSV row {index}.")
        try:
            ip = str(ipaddress.IPv4Address(row[labels["ip"]].strip()))
        except ValueError as exc:
            raise ValueError(f"Invalid IPv4 address on CSV row {index}.") from exc
        mac = normalize_mac(row[labels["mac"]])
        if not mac:
            raise ValueError(f"Invalid MAC address on CSV row {index}.")
        if ip in addresses:
            name = row.get(labels.get("hostname", ""), "").strip()[:255]
            key = (mac, ip)
            if key not in leases or name:
                leases[key] = {"ip": ip, "mac": mac, "hostname": name}
    if not leases:
        raise ValueError("The CSV has no leases in this range.")
    return [leases[key] for key in sorted(leases)]


def _snapshot(conn, scope):
    row = conn.execute("SELECT * FROM census_snapshots WHERE scope=?", (scope,)).fetchone()
    if not row:
        return {"range": scope, "imported_at": None, "leases": []}
    owners = dict(conn.execute("SELECT mac, owner FROM census_owners WHERE scope=?", (scope,)))
    first_seen = dict(conn.execute("SELECT mac, first_seen FROM census_seen WHERE scope=?", (scope,)))
    current = json.loads(row["leases"])
    previous = json.loads(row["previous"]) if row["previous"] is not None else None
    old_ips = {}
    for lease in previous or []:
        old_ips.setdefault(lease["mac"], set()).add(lease["ip"])
    current_ips, current_macs = {}, {}
    for lease in current:
        current_ips.setdefault(lease["mac"], set()).add(lease["ip"])
        current_macs.setdefault(lease["ip"], set()).add(lease["mac"])
    for lease in current:
        mac, ip = lease["mac"], lease["ip"]
        lease["owner"] = owners.get(mac, "")
        before = old_ips.get(mac, set())
        if len(current_ips[mac]) > 1 or len(current_macs[ip]) > 1 or len(before) > 1:
            lease.update(change="ambiguous", previous_ip=None)
        elif previous is None:
            lease.update(change="baseline", previous_ip=None)
        elif not before:
            lease.update(change="new" if first_seen.get(mac) == row["imported_at"] else "returned", previous_ip=None)
        elif ip not in before:
            lease.update(change="moved", previous_ip=next(iter(before)))
        else:
            lease.update(change="unchanged", previous_ip=None)
    return {"range": scope, "imported_at": row["imported_at"], "leases": current}


def get(spec: str) -> dict:
    parse_network(spec)
    with db.get_conn() as conn:
        conn.execute("BEGIN")
        return _snapshot(conn, spec_label(spec))


def import_csv(spec: str, raw: str) -> dict:
    if len(raw.encode("utf-8")) > MAX_CSV:
        raise ValueError("CSV must be 256 KB or smaller.")
    scope = spec_label(spec)
    try:
        leases = parse_leases(raw, set(parse_network(spec)))
    except csv.Error as exc:
        raise ValueError("Could not read the CSV. Check the comma separators and quotes.") from exc
    encoded = json.dumps(leases)
    with db.get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        now = time.time()
        changed = conn.execute(
            "INSERT INTO census_snapshots(scope,imported_at,leases) VALUES(?,?,?) "
            "ON CONFLICT(scope) DO UPDATE SET previous=census_snapshots.leases, "
            "leases=excluded.leases,imported_at=excluded.imported_at "
            "WHERE census_snapshots.leases<>excluded.leases",
            (scope, now, encoded),
        ).rowcount
        if changed:
            conn.executemany("INSERT OR IGNORE INTO census_seen VALUES(?,?,?)",
                             ((scope, mac, now) for mac in {lease["mac"] for lease in leases}))
        return _snapshot(conn, scope)


def set_owner(spec: str, mac: str, owner: str) -> dict:
    parse_network(spec)
    scope = spec_label(spec)
    with db.get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        state = _snapshot(conn, scope)
        if not any(row["mac"] == mac for row in state["leases"]):
            raise ValueError("This device is absent from the current lease snapshot.")
        if owner:
            conn.execute("INSERT INTO census_owners VALUES(?,?,?) "
                         "ON CONFLICT(scope,mac) DO UPDATE SET owner=excluded.owner", (scope, mac, owner))
        else:
            conn.execute("DELETE FROM census_owners WHERE scope=? AND mac=?", (scope, mac))
        return _snapshot(conn, scope)
