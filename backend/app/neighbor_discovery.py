"""Combine local CDP, LLDP, and MNDP observations into a saved inventory."""

import errno
import json
import time
from concurrent.futures import ThreadPoolExecutor
from threading import Lock

import psutil

from . import database as db, link_neighbors, mndp
from .config import settings


_RUN_LOCK = Lock()


def _merge(rows: list[dict]) -> list[dict]:
    devices: dict[str, dict] = {}
    for row in rows:
        mac = row["mac"]
        if mac not in devices:
            if len(devices) >= mndp.MAX_NEIGHBORS:
                continue
            devices[mac] = row
            continue
        previous = devices[mac]
        fields = {key: previous.get(key) or value for key, value in row.items() if key != "protocols"}
        fields["protocols"] = sorted(set(previous["protocols"]) | set(row["protocols"]))
        devices[mac] = fields
    return sorted(devices.values(), key=lambda row: (row["identity"].casefold(), row["mac"]))


def last_result() -> dict | None:
    with db.get_conn() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key='mndp_last_result'").fetchone()
    return json.loads(row["value"]) if row else None


def status() -> dict:
    return {
        "enabled": settings.mndp_enabled,
        "interfaces": mndp.interfaces(),
        "listen_seconds": link_neighbors.WAIT_SECONDS + 2 if link_neighbors.available() else mndp.WAIT_SECONDS,
        "result": last_result(),
    }


def _mndp_rows(local: dict[str, str]) -> tuple[list[dict], str | None]:
    try:
        return [{**row, "protocols": ["MNDP"]} for row in mndp.collect(local)], None
    except OSError as exc:
        if exc.errno in (errno.EADDRINUSE, 10048):
            return [], "MNDP could not listen on UDP 5678 because another process is using it."
        return [], "Could not use UDP 5678 for MNDP. Check the selected interface and firewall."
    except RuntimeError as exc:
        return [], str(exc)


def find_neighbors(name: str, address: str) -> dict:
    if not settings.mndp_enabled:
        raise ValueError("Neighbor discovery needs access to a LAN interface. Use the Ubuntu host-network configuration in Docker.")
    local = next((row for row in mndp.interfaces() if row["name"] == name and row["address"] == address), None)
    if local is None:
        raise ValueError("Choose an available local network interface.")
    if not _RUN_LOCK.acquire(blocking=False):
        raise RuntimeError("Neighbor discovery is already running. Try again when it finishes.")
    try:
        own_macs = {
            entry.address.replace("-", ":").upper()
            for entry in psutil.net_if_addrs().get(name, [])
            if entry.family == psutil.AF_LINK
        }
        with ThreadPoolExecutor(max_workers=1) as listener:
            pending = listener.submit(link_neighbors.listen, name, own_macs)
            mndp_rows, mndp_warning = _mndp_rows(local)
            link_rows, link_warning = pending.result()
        if mndp_warning and link_warning and not link_rows:
            raise RuntimeError(f"{mndp_warning} {link_warning}")

        rows = _merge(mndp_rows + link_rows)
        result = {
            "network": local, "checked_at": time.time(), "neighbors": rows,
            "limit_reached": len(rows) == mndp.MAX_NEIGHBORS,
            "warnings": [warning for warning in (mndp_warning, link_warning) if warning],
        }
        with db.get_conn() as conn:
            conn.execute(
                "INSERT INTO settings(key,value) VALUES('mndp_last_result',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (json.dumps(result),),
            )
        return result
    finally:
        _RUN_LOCK.release()
