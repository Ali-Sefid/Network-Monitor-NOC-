"""Compare saved CDP/LLDP evidence without polling the network."""
import ipaddress
import json
import time

from . import database as db
from .network_census import normalize_mac
from .ports import port_key

MAX_MOVES = 100


def _address(raw):
    try:
        return str(ipaddress.ip_address(raw)) if raw else None
    except ValueError:
        return None


def _known_locations(conn) -> dict:
    rows = [dict(row) for row in conn.execute(
        "SELECT device,local_port,neighbor_device,neighbor_ip,seen_at,chassis_id "
        "FROM lldp_neighbors WHERE is_mock=0 UNION ALL "
        "SELECT device,local_port,neighbor_device,neighbor_ip,seen_at,'' FROM cdp_neighbors WHERE is_mock=0"
    )]
    macs_by_ip = {}
    for row in rows:
        row["ip"] = _address(row["neighbor_ip"])
        row["mac"] = normalize_mac(row["chassis_id"])
        if row["ip"] and row["mac"]:
            macs_by_ip.setdefault(row["ip"], set()).add(row["mac"])
    by_identity = {}
    for row in rows:
        name, ip = row["neighbor_device"].strip(), row["ip"]
        macs = macs_by_ip.get(ip, set())
        if len(macs) > 1 or not row["local_port"].strip():
            continue
        mac = row["mac"] or next(iter(macs), None)
        if not mac and not (ip and name):
            continue
        identity = f"mac:{mac}" if mac else f"ip:{ip}:{name.casefold().split('.')[0]}"
        location = (row["device"], port_key(row["local_port"]))
        observations = by_identity.setdefault(identity, {})
        previous = observations.get(location)
        if not previous or row["seen_at"] >= previous["seen_at"]:
            observations[location] = {
                "name": name or ip or mac, "device": location[0], "port": location[1],
                "seen_at": row["seen_at"],
            }
    return {key: next(iter(locations.values())) for key, locations in by_identity.items() if len(locations) == 1}


def _read(row) -> dict:
    return {"captured_at": row["captured_at"], "neighbors": len(json.loads(row["neighbors"])),
            "moves": json.loads(row["moves"])} if row else {"captured_at": None, "neighbors": 0, "moves": []}


def get() -> dict:
    with db.get_conn() as conn:
        return _read(conn.execute("SELECT * FROM neighbor_capture WHERE id=1").fetchone())


def capture() -> dict:
    with db.get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        previous = conn.execute("SELECT * FROM neighbor_capture WHERE id=1").fetchone()
        current = _known_locations(conn)
        if not current:
            raise ValueError("There are no unambiguous saved neighbors to capture. Run CDP or LLDP on managed switches first.")
        before = json.loads(previous["neighbors"]) if previous else {}
        moves = _read(previous)["moves"]
        for identity in before.keys() & current.keys():
            old, new = before[identity], current[identity]
            if (old["device"], old["port"]) != (new["device"], new["port"]) and new["seen_at"] > old["seen_at"]:
                moves.append({"name": new["name"], "before": old, "after": new})
        moves = sorted(moves, key=lambda row: row["after"]["seen_at"], reverse=True)[:MAX_MOVES]
        captured_at = time.time()
        conn.execute(
            "INSERT INTO neighbor_capture VALUES(1,?,?,?) ON CONFLICT(id) DO UPDATE SET "
            "captured_at=excluded.captured_at,neighbors=excluded.neighbors,moves=excluded.moves",
            (captured_at, json.dumps(current), json.dumps(moves)),
        )
        return {"captured_at": captured_at, "neighbors": len(current), "moves": moves}
