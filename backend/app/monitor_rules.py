"""Device alert profiles and opt-in switch interface rules."""
import json

from . import bandwidth, database as db, notifications
from .ports import port_key

DEFAULT_PORT = {"utilization": 85, "mbps": 100, "duration": 600}


def profiles():
    with db.get_conn() as conn:
        return {"profiles": [dict(r) for r in conn.execute("SELECT * FROM monitoring_profiles ORDER BY name")],
                "assignments": dict(conn.execute("SELECT target,profile FROM device_profiles"))}


def rules_for_cycle():
    with db.get_conn() as conn:
        profiles = {r["target"]: dict(r) for r in conn.execute(
            "SELECT d.target,p.* FROM device_profiles d JOIN monitoring_profiles p ON p.name=d.profile")}
        watches = {}
        for r in conn.execute("SELECT * FROM watched_ports"):
            watches.setdefault(r["target"], []).append(dict(r))
        return profiles, watches


def transition(target, port, metric, triggered, message, active, label=None):
    kind = f"port:{port}:{metric}"
    key = (target, kind)
    if triggered and key not in active:
        db.open_alert(target, kind, message)
        active.add(key)
        notifications.notify(message, "port", target)
    elif not triggered and key in active:
        db.resolve_alerts(target, kind)
        active.remove(key)
        notifications.notify(f"{target} · {label or port}: {metric} recovered", "recovery", target)


def evaluate_ports(name, watches, policy, interval, active):
    with db.get_conn() as conn:
        rows = conn.execute("SELECT ts,up,extra FROM samples WHERE target=? ORDER BY ts DESC,id DESC LIMIT 2", (name,)).fetchall()
    samples = [{**dict(r), "extra": json.loads(r["extra"] or "{}")} for r in reversed(rows)]
    current = samples[-1]
    interfaces = {port_key(i["name"]): i for i in (current["extra"] or {}).get("interfaces", []) if i.get("name")} if current["up"] else {}
    rates = {}
    if any(w["traffic_alerts"] for w in watches) and len(samples) == 2 and samples[0]["up"] and current["ts"] - samples[0]["ts"] <= max(2 * interval, 30):
        previous = {i.get("index"): i.get("name") for i in (samples[0]["extra"] or {}).get("interfaces", [])}
        rates = {port_key(i["name"]): i["points"][-1] for i in bandwidth.interface_rates(samples)
                 if previous.get(i["index"]) == i["name"]}
    for watch in watches:
        port = watch["port"]
        iface = interfaces.get(port, {})
        label = f"{watch['role']} · {iface.get('name') or port}"
        code = iface.get("oper_code") if "oper_code" in iface else {"up": 1, "down": 2}.get(iface.get("oper_status"))
        if code in (1, 2, 7):
            transition(name, port, "link", code != 1, f"{name} · {label} link down", active, label)
        if not watch["traffic_alerts"]:
            continue
        since = []
        speed = iface.get("speed_bps")
        limit = speed * policy["utilization"] / 100 if speed else policy["mbps"] * 1e6
        for direction in ("in", "out"):
            rate = rates.get(port, {}).get(direction + "_bps")
            start = None
            if rate is not None and code == 1:
                if rate >= limit:
                    start = watch[direction + "_since"] or samples[0]["ts"]
                    if current["ts"] - start >= policy["duration"]:
                        transition(name, port, direction, True, f"{name} · {port} traffic {direction}: "
                                   f"{rate / 1e6:.1f} Mbps for at least {policy['duration']}s", active)
                else:
                    transition(name, port, direction, False, "", active)
            since.append(start)
        if since != [watch["in_since"], watch["out_since"]]:
            with db.get_conn() as conn:
                conn.execute("UPDATE watched_ports SET in_since=?,out_since=? WHERE target=? AND port=?", (*since, name, port))
