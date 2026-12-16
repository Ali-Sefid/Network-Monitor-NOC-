"""Reconstruct the last hour from stored observations, without polling devices."""
import json
import time

from . import database as db
from .ports import port_key, port_oper_code

WINDOW_SECONDS = 3600


def _port_states(sample, watches):
    states = {}
    if sample and sample["up"] and sample["extra"]:
        try:
            interfaces = (json.loads(sample["extra"]) or {}).get("interfaces", [])
        except (ValueError, AttributeError):
            interfaces = []
        for iface in interfaces or []:
            if not isinstance(iface, dict) or not isinstance(iface.get("name"), str):
                continue
            key = port_key(iface["name"])
            if key in watches:
                code = port_oper_code(iface)
                states[key] = "up" if code == 1 else "down" if code in (2, 7) else "unknown"
    return {key: states.get(key, "unknown") for key in watches}


def _target_history(conn, target, watches, start, end, events):
    name = target["name"]
    extra = "extra" if watches else "NULL AS extra"
    previous = conn.execute(
        f"SELECT ts, up, {extra} FROM samples WHERE target=? AND ts<=? ORDER BY ts DESC, id DESC LIMIT 1",
        (name, start),
    ).fetchone()
    pause = conn.execute(
        "SELECT MAX(ts) FROM monitoring_pauses WHERE target=? AND ts<=?", (name, start),
    ).fetchone()[0]
    paused = pause is not None and (previous is None or pause > previous["ts"])
    status = "paused" if paused else "unknown" if previous is None else "up" if previous["up"] else "down"
    ports = _port_states(None if paused else previous, watches)
    baseline = {
        "name": name, "address": target["address"], "status": status,
        "ports": [{"key": key, "role": role, "status": ports[key]} for key, role in watches.items()],
    }

    # A pause lasts until the next recorded check. Missing interface data never
    # counts as a link failure, even when the device itself stops answering.
    observations = conn.execute(
        f"SELECT ts, up, {extra}, id FROM samples WHERE target=? AND ts>? AND ts<=? "
        "UNION ALL SELECT ts, NULL, NULL, 0 FROM monitoring_pauses WHERE target=? AND ts>? AND ts<=? "
        "ORDER BY ts, id",
        (name, start, end, name, start, end),
    )
    for row in observations:
        paused = row["up"] is None
        current = "paused" if paused else "up" if row["up"] else "down"
        if current != status:
            events.append({"type": "target", "ts": row["ts"], "target": name, "status": current})
            status = current
        current_ports = _port_states(row, watches) if watches else {}
        for key, state in current_ports.items():
            if state != ports[key]:
                events.append({
                    "type": "port", "ts": row["ts"], "target": name,
                    "port": key, "role": watches[key], "status": state,
                })
        ports = current_ports
    return baseline


def last_hour() -> dict:
    events: list[dict] = []
    with db.get_conn() as conn:
        conn.execute("BEGIN")
        end = time.time()
        start = end - WINDOW_SECONDS
        watched: dict[str, dict[str, str]] = {}
        for row in conn.execute("SELECT target, port, role FROM watched_ports ORDER BY target, port"):
            watched.setdefault(row["target"], {})[row["port"]] = row["role"]
        baselines = [
            _target_history(conn, target, watched.get(target["name"], {}), start, end, events)
            for target in conn.execute("SELECT name, address FROM targets ORDER BY name")
        ]
        events.extend({"type": "alert", "ts": row["ts"], "target": row["target"],
                       "kind": row["kind"], "message": row["message"]}
                      for row in conn.execute(
                          "SELECT ts, target, kind, message FROM alerts WHERE ts>=? AND ts<=? ORDER BY ts, id",
                          (start, end),
                      ))
    events.sort(key=lambda event: event["ts"])
    return {"start": start, "end": end, "targets": baselines, "events": events}
