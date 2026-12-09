"""One observation per hour for the last seven days on the current endpoint."""
from . import database as db


def record(inventory: dict) -> None:
    ts = inventory.get("collected_at")
    if not ts:
        return
    key = "vmware_capacity_history"
    previous = db.read_json_key(key) or {}
    history = previous.get("stores", {}) if previous.get("source") == inventory["source"] else {}
    stores = {}
    for ds in inventory.get("datastores", []):
        ident, capacity, free = ds["moid"], ds.get("capacity_gb"), ds.get("free_gb")
        points = history.get(ident, [])
        points = [p for p in points if ts - 7 * 86400 <= p[0] <= ts]
        if not ds.get("accessible") or capacity is None or free is None or not 0 <= free <= capacity:
            stores[ident] = points
            continue
        if points and points[-1][2] != capacity:
            points = []
        points = [p for p in points if int(p[0] // 3600) != int(ts // 3600)]
        points.append([ts, free, capacity])
        stores[ident] = points
        days = (ts - points[0][0]) / 86400
        if len(points) < 3 or days < 1:
            continue
        rate = (points[0][1] - free) / days
        ds["forecast"] = {"window_days": round(days, 1), "samples": len(points),
                          "growth_gb_day": round(rate, 2),
                          "days_left": round(free / rate, 1) if rate > 0 else None}
    db.write_json_key(key, {"source": inventory["source"], "stores": stores})
