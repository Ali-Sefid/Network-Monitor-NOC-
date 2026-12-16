"""Combine stored read-only neighbor and interface observations by local port."""
import json

from . import database as db
from .topology import _short_port


def port_key(port: str) -> str:
    return _short_port(port.strip()).casefold()


def port_oper_code(interface: dict) -> int | None:
    if "oper_code" in interface:
        return interface["oper_code"]
    status = interface.get("oper_status")
    return 1 if status == "up" else 2 if status == "down" else None


def inventory(device: str) -> list[dict]:
    rows: dict[str, dict] = {}

    def entry(name: str) -> dict:
        key = port_key(name)
        return rows.setdefault(key, {"key": key, "name": name, "neighbors": [],
                                     "last_seen": None, "speed_bps": None,
                                     "oper_status": None, "interface_sample_at": None, "note": ""})

    sample = db.device_interface_sample(device)
    if sample:
        try:
            interfaces = (json.loads(sample["extra"]) or {}).get("interfaces") or []
        except (AttributeError, ValueError):
            interfaces = []
        for interface in interfaces:
            name = (interface.get("name") or "").strip()
            if name:
                entry(name).update(
                    speed_bps=interface.get("speed_bps"), oper_status=interface.get("oper_status"),
                    interface_sample_at=sample["ts"], last_seen=sample["ts"],
                )

    for protocol, neighbors in (("LLDP", db.list_lldp_neighbors(device)), ("CDP", db.list_cdp_neighbors(device))):
        for neighbor in neighbors:
            if not neighbor["local_port"].strip():
                continue
            port = entry(neighbor["local_port"])
            port["neighbors"].append({
                "protocol": protocol, "device": neighbor["neighbor_device"],
                "port": neighbor["neighbor_port"], "address": neighbor["neighbor_ip"],
                "seen_at": neighbor["seen_at"],
            })
            port["last_seen"] = max(port["last_seen"] or 0, neighbor["seen_at"])

    watched = {}
    if sample:
        with db.get_conn() as conn:
            watched = {r["port"]: dict(r) for r in conn.execute(
                "SELECT port, role, traffic_alerts FROM watched_ports WHERE target=?", (sample["target"],))}
        for key in watched:
            entry(key)
    for key, note in db.port_notes(device).items():
        entry(key)["note"] = note
    for port in rows.values():
        watch = watched.get(port["key"])
        port["watched"] = watch is not None
        port["role"] = watch["role"] if watch else None
        port["traffic_alerts"] = bool(watch and watch["traffic_alerts"])
        port["monitor_target"] = sample["target"] if sample and (port["interface_sample_at"] or port["watched"]) else None
        port["neighbors"].sort(key=lambda neighbor: neighbor["seen_at"], reverse=True)
    return sorted(rows.values(), key=lambda port: port["key"])
