"""SQLite storage layer.

Why SQLite? Zero setup, single file, perfect for learning and small labs.
The SQL here is intentionally plain so you can later swap to TimescaleDB/Postgres
by changing only this module (see README "Scaling up").
"""
import ipaddress
import json
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from threading import RLock

from .config import settings

monitoring_changes = RLock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS targets (
    name        TEXT PRIMARY KEY,
    type        TEXT NOT NULL,
    address     TEXT NOT NULL,
    config      TEXT,
    paused INTEGER NOT NULL DEFAULT 0,
    monitoring_revision INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS isp_subscriptions (
    id TEXT PRIMARY KEY,
    data TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS monitoring_profiles (
    name TEXT PRIMARY KEY, failures INTEGER NOT NULL, latency REAL NOT NULL,
    utilization REAL NOT NULL, mbps REAL NOT NULL, duration INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS device_profiles (target TEXT PRIMARY KEY, profile TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS watched_ports (
    target TEXT NOT NULL, port TEXT NOT NULL, in_since REAL, out_since REAL,
    PRIMARY KEY(target,port)
);
CREATE TRIGGER IF NOT EXISTS remove_monitor_rules AFTER DELETE ON targets BEGIN
    DELETE FROM device_profiles WHERE target=OLD.name;
    DELETE FROM watched_ports WHERE target=OLD.name;
END;
CREATE TRIGGER IF NOT EXISTS rename_monitor_rules AFTER UPDATE OF name ON targets BEGIN
    UPDATE device_profiles SET target=NEW.name WHERE target=OLD.name;
    UPDATE watched_ports SET target=NEW.name WHERE target=OLD.name;
END;
CREATE TRIGGER IF NOT EXISTS reset_port_watch AFTER UPDATE OF address,type ON targets
WHEN OLD.address<>NEW.address OR OLD.type<>NEW.type BEGIN
    DELETE FROM watched_ports WHERE target=NEW.name;
    UPDATE alerts SET active=0 WHERE target=NEW.name AND kind GLOB 'port:*';
END;

CREATE TABLE IF NOT EXISTS monitoring_pauses (
    target TEXT NOT NULL,
    ts REAL NOT NULL,
    PRIMARY KEY (target, ts)
);

CREATE TABLE IF NOT EXISTS census_snapshots (
    scope TEXT PRIMARY KEY, imported_at REAL NOT NULL, leases TEXT NOT NULL, previous TEXT
);
CREATE TABLE IF NOT EXISTS census_owners (
    scope TEXT NOT NULL, mac TEXT NOT NULL, owner TEXT NOT NULL, PRIMARY KEY(scope, mac)
);
CREATE TABLE IF NOT EXISTS census_seen (
    scope TEXT NOT NULL, mac TEXT NOT NULL, first_seen REAL NOT NULL, PRIMARY KEY(scope, mac)
);
CREATE TABLE IF NOT EXISTS neighbor_capture (
    id INTEGER PRIMARY KEY CHECK(id=1), captured_at REAL NOT NULL, neighbors TEXT NOT NULL, moves TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS service_catalog (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL COLLATE NOCASE UNIQUE,
    owner TEXT NOT NULL, archived INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS service_dependencies (
    service_id INTEGER NOT NULL, target TEXT NOT NULL, PRIMARY KEY(service_id, target)
);
CREATE INDEX IF NOT EXISTS idx_service_dependencies_target ON service_dependencies(target);
CREATE TRIGGER IF NOT EXISTS rename_service_dependency AFTER UPDATE OF name ON targets BEGIN
    UPDATE OR IGNORE service_dependencies SET target=NEW.name WHERE target=OLD.name;
    DELETE FROM service_dependencies WHERE target=OLD.name AND OLD.name<>NEW.name;
END;

CREATE TABLE IF NOT EXISTS settings (
    key         TEXT PRIMARY KEY,
    value       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vmware_exclusions (
    endpoint TEXT NOT NULL,
    moid TEXT NOT NULL,
    PRIMARY KEY (endpoint, moid)
);

CREATE TABLE IF NOT EXISTS topology_baselines (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL,
    created_at  REAL NOT NULL,
    graph       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS samples (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    target      TEXT NOT NULL,
    ts          REAL NOT NULL,
    up          INTEGER NOT NULL,
    latency_ms  REAL,
    status_code INTEGER,
    cpu         REAL,
    mem         REAL,
    extra       TEXT
);
CREATE INDEX IF NOT EXISTS idx_samples_target_ts ON samples(target, ts);

CREATE TABLE IF NOT EXISTS alerts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    target      TEXT NOT NULL,
    ts          REAL NOT NULL,
    kind        TEXT NOT NULL,
    message     TEXT NOT NULL,
    active      INTEGER NOT NULL DEFAULT 1,
    acknowledged_by TEXT,
    acknowledged_at REAL,
    notification_muted INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_alerts_active ON alerts(active);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);

CREATE TABLE IF NOT EXISTS maintenance_windows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT,
    starts_at REAL NOT NULL,
    ends_at REAL NOT NULL,
    reason TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_maintenance_ends ON maintenance_windows(ends_at);

CREATE TABLE IF NOT EXISTS probe_observations (
    target TEXT NOT NULL,
    location TEXT NOT NULL,
    observed_at REAL NOT NULL,
    up INTEGER NOT NULL,
    latency_ms REAL,
    PRIMARY KEY (target, location)
);

CREATE TABLE IF NOT EXISTS uptime_rollup (
    target            TEXT NOT NULL,
    bucket            INTEGER NOT NULL,   -- unix timestamp of the hour start (UTC)
    samples           INTEGER NOT NULL,
    up_samples        INTEGER NOT NULL,
    down_seconds      REAL NOT NULL DEFAULT 0,
    outages           INTEGER NOT NULL DEFAULT 0,
    longest_outage_s  REAL NOT NULL DEFAULT 0,
    ends_down         INTEGER NOT NULL DEFAULT 0,  -- last sample of the hour was down
    open_run_s        REAL NOT NULL DEFAULT 0,     -- that outage's length so far
    PRIMARY KEY (target, bucket)
);

CREATE TABLE IF NOT EXISTS notification_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          REAL NOT NULL,
    channel     TEXT NOT NULL,
    target      TEXT NOT NULL DEFAULT '',
    kind        TEXT NOT NULL DEFAULT 'info',
    message     TEXT NOT NULL,
    ok          INTEGER NOT NULL,
    detail      TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_notif_ts ON notification_log(ts);

CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    cidr        TEXT NOT NULL,
    status      TEXT NOT NULL,
    total       INTEGER NOT NULL,
    scanned     INTEGER NOT NULL DEFAULT 0,
    found       INTEGER NOT NULL DEFAULT 0,
    started_at  REAL NOT NULL,
    finished_at REAL,
    concurrency INTEGER NOT NULL DEFAULT 24,
    timeout     INTEGER NOT NULL DEFAULT 1,
    error       TEXT,
    hosts_json  TEXT
);

CREATE TABLE IF NOT EXISTS discovered_hosts (
    ip          TEXT PRIMARY KEY,
    hostname    TEXT,
    latency_ms  REAL,
    scan_id     INTEGER,
    first_seen  REAL NOT NULL,
    last_seen   REAL NOT NULL,
    open_ports  TEXT,
    os_guess    TEXT,
    deep_scanned_at REAL
);

CREATE TABLE IF NOT EXISTS cdp_neighbors (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    device          TEXT NOT NULL,
    local_port      TEXT NOT NULL,
    neighbor_device TEXT NOT NULL,
    neighbor_port   TEXT NOT NULL DEFAULT '',
    neighbor_ip     TEXT,
    platform        TEXT NOT NULL DEFAULT '',
    version         TEXT NOT NULL DEFAULT '',
    capabilities    TEXT NOT NULL DEFAULT '[]',
    seen_at         REAL NOT NULL,
    is_mock         INTEGER NOT NULL DEFAULT 0,
    UNIQUE(device, local_port, neighbor_device, neighbor_port)
);
CREATE INDEX IF NOT EXISTS idx_cdp_device ON cdp_neighbors(device);

CREATE TABLE IF NOT EXISTS switch_port_notes (
    device TEXT NOT NULL,
    port TEXT NOT NULL,
    note TEXT NOT NULL,
    PRIMARY KEY (device, port)
);

CREATE TABLE IF NOT EXISTS lldp_neighbors (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    device          TEXT NOT NULL,
    local_port      TEXT NOT NULL,
    neighbor_device TEXT NOT NULL,
    neighbor_port   TEXT NOT NULL DEFAULT '',
    neighbor_ip     TEXT,
    chassis_id      TEXT NOT NULL DEFAULT '',
    sys_desc        TEXT NOT NULL DEFAULT '',
    capabilities    TEXT NOT NULL DEFAULT '[]',
    seen_at         REAL NOT NULL,
    is_mock         INTEGER NOT NULL DEFAULT 0,
    UNIQUE(device, local_port, neighbor_device, neighbor_port)
);
CREATE INDEX IF NOT EXISTS idx_lldp_device ON lldp_neighbors(device);
"""


def _connect() -> sqlite3.Connection:
    Path(settings.db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(settings.db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    # The collector, a sweep and a deep scan all write here. Without a wait, the second
    # writer gets an instant "database is locked" instead of its turn.
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


@contextmanager
def get_conn():
    conn = _connect()
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with get_conn() as conn:
        conn.executescript(SCHEMA)
        for table in ("cdp_neighbors", "lldp_neighbors"):
            columns = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
            if "is_mock" not in columns:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN is_mock INTEGER NOT NULL DEFAULT 0")
        watch_cols = {row[1] for row in conn.execute("PRAGMA table_info(watched_ports)")}
        if "role" not in watch_cols:
            conn.execute("ALTER TABLE watched_ports ADD COLUMN role TEXT NOT NULL DEFAULT 'Uplink'")
        if "traffic_alerts" not in watch_cols:
            conn.execute("ALTER TABLE watched_ports ADD COLUMN traffic_alerts INTEGER NOT NULL DEFAULT 1")
        probe_cols = {row[1] for row in conn.execute("PRAGMA table_info(probe_observations)")}
        for col, decl in (("source_ip", "TEXT"), ("reason", "TEXT"), ("last_success", "REAL")):
            if col not in probe_cols:
                conn.execute(f"ALTER TABLE probe_observations ADD COLUMN {col} {decl}")
                if col == "last_success":
                    conn.execute("UPDATE probe_observations SET last_success=observed_at WHERE up=1")
        alert_cols = [row[1] for row in conn.execute("PRAGMA table_info(alerts)")]
        for col, decl in (("acknowledged_by", "TEXT"), ("acknowledged_at", "REAL"),
                          ("notification_muted", "INTEGER NOT NULL DEFAULT 0")):
            if col not in alert_cols:
                conn.execute(f"ALTER TABLE alerts ADD COLUMN {col} {decl}")
        # Lightweight migrations for databases created before newer columns existed.
        sample_cols = [row[1] for row in conn.execute("PRAGMA table_info(samples)")]
        if "extra" not in sample_cols:
            conn.execute("ALTER TABLE samples ADD COLUMN extra TEXT")
        target_cols = [row[1] for row in conn.execute("PRAGMA table_info(targets)")]
        if "config" not in target_cols:
            conn.execute("ALTER TABLE targets ADD COLUMN config TEXT")
        for column in ("paused", "monitoring_revision"):
            if column not in target_cols:
                conn.execute(f"ALTER TABLE targets ADD COLUMN {column} INTEGER NOT NULL DEFAULT 0")
        host_cols = [row[1] for row in conn.execute("PRAGMA table_info(discovered_hosts)")]
        for col, decl in (("open_ports", "TEXT"), ("os_guess", "TEXT"), ("deep_scanned_at", "REAL")):
            if col not in host_cols:
                conn.execute(f"ALTER TABLE discovered_hosts ADD COLUMN {col} {decl}")
        scan_cols = [row[1] for row in conn.execute("PRAGMA table_info(scans)")]
        for col, decl in (("concurrency", "INTEGER NOT NULL DEFAULT 24"), ("timeout", "INTEGER NOT NULL DEFAULT 1"),
                          ("error", "TEXT"), ("hosts_json", "TEXT")):
            if col not in scan_cols:
                conn.execute(f"ALTER TABLE scans ADD COLUMN {col} {decl}")
        rollup_cols = [row[1] for row in conn.execute("PRAGMA table_info(uptime_rollup)")]
        for col, decl in (("ends_down", "INTEGER NOT NULL DEFAULT 0"), ("open_run_s", "REAL NOT NULL DEFAULT 0")):
            if col not in rollup_cols:
                conn.execute(f"ALTER TABLE uptime_rollup ADD COLUMN {col} {decl}")
        # A sweep killed by a crash, a reboot or a stopped container never reached
        # finish_scan, so its archive row still says 'running'. Nothing can cancel a task
        # that does not exist: Discover would show a frozen progress bar on every reload,
        # keep the CIDR box disabled and refuse to clear the archive.
        conn.execute(
            "UPDATE scans SET status='error', error='interrupted by a backend restart', "
            "finished_at=COALESCE(finished_at, ?) WHERE status='running'",
            (time.time(),),
        )


# --- Target CRUD (the database is the source of truth; TOML is only a first-run seed) ---

def _row_to_target(row: sqlite3.Row) -> dict:
    t = {"name": row["name"], "type": row["type"], "address": row["address"]}
    if row["config"]:
        try:
            t.update(json.loads(row["config"]))
        except json.JSONDecodeError:
            pass
    return {**t, "paused": bool(row["paused"]), "monitoring_revision": row["monitoring_revision"]}


def list_targets() -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM targets ORDER BY name").fetchall()
    return [_row_to_target(r) for r in rows]


def get_target(name: str) -> dict | None:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM targets WHERE name=?", (name,)).fetchone()
    return _row_to_target(row) if row else None


def upsert_target(target: dict) -> None:
    config = {k: v for k, v in target.items()
              if k not in ("name", "type", "address", "paused", "monitoring_revision")}
    with monitoring_changes, get_conn() as conn:
        conn.execute(
            "DELETE FROM probe_observations WHERE target IN "
            "(SELECT name FROM targets WHERE name=? AND (type<>? OR address<>?))",
            (target["name"], target["type"], target["address"]),
        )
        conn.execute(
            "INSERT INTO targets(name, type, address, config, paused, monitoring_revision) VALUES(?,?,?,?,?,?) "
            "ON CONFLICT(name) DO UPDATE SET type=excluded.type, address=excluded.address, config=excluded.config",
            (target["name"], target["type"], target["address"], json.dumps(config) if config else None,
             bool(target.get("paused")), target.get("monitoring_revision", 0)),
        )


def set_monitoring_paused(name: str, paused: bool) -> bool:
    """Apply an idempotent change and mark the break in uptime measurements."""
    with monitoring_changes, get_conn() as conn:
        row = conn.execute("SELECT paused FROM targets WHERE name=?", (name,)).fetchone()
        if row is None:
            return False
        if bool(row["paused"]) != paused:
            conn.execute("UPDATE targets SET paused=?, monitoring_revision=monitoring_revision+1 WHERE name=?",
                         (paused, name))
            if paused:
                conn.execute("INSERT OR IGNORE INTO monitoring_pauses(target, ts) VALUES(?,?)", (name, time.time()))
        return True


def insert_targets_if_absent(targets: list[dict]) -> list[str]:
    created = []
    with get_conn() as conn:
        for target in targets:
            config = {k: v for k, v in target.items() if k not in ("name", "type", "address")}
            if conn.execute(
                "INSERT INTO targets(name, type, address, config) VALUES(?,?,?,?) ON CONFLICT(name) DO NOTHING",
                (target["name"], target["type"], target["address"], json.dumps(config) if config else None),
            ).rowcount:
                created.append(target["name"])
    return created


def vmware_exclusions(endpoint: str) -> set[str]:
    with get_conn() as conn:
        rows = conn.execute("SELECT moid FROM vmware_exclusions WHERE endpoint=?", (endpoint,))
        return {row["moid"] for row in rows}


def resume_vm(endpoint: str, moid: str) -> None:
    with get_conn() as conn:
        conn.execute("DELETE FROM vmware_exclusions WHERE endpoint=? AND moid=?", (endpoint, moid))


def delete_target(name: str, *, vm_exclusion: tuple[str, str] | None = None) -> None:
    with get_conn() as conn:
        if vm_exclusion is not None:
            conn.execute("INSERT OR IGNORE INTO vmware_exclusions(endpoint, moid) VALUES(?,?)", vm_exclusion)
        conn.execute("DELETE FROM probe_observations WHERE target=?", (name,))
        conn.execute("DELETE FROM targets WHERE name=?", (name,))
        conn.execute("DELETE FROM monitoring_pauses WHERE target=?", (name,))
        conn.execute("DELETE FROM samples WHERE target=?", (name,))
        conn.execute("DELETE FROM alerts WHERE target=?", (name,))
        conn.execute("DELETE FROM uptime_rollup WHERE target=?", (name,))


def rename_target(old: str, new: str) -> None:
    """Move a target to a new name, taking its history, alerts and rollups along.

    Deleting and re-creating the row would silently destroy every sample and the
    whole uptime/SLA record of a device that only got a nicer label.
    """
    with monitoring_changes, get_conn() as conn:
        conn.execute("UPDATE targets SET name=? WHERE name=?", (new, old))
        conn.execute("UPDATE samples SET target=? WHERE target=?", (new, old))
        conn.execute("UPDATE monitoring_pauses SET target=? WHERE target=?", (new, old))
        conn.execute("UPDATE alerts SET target=? WHERE target=?", (new, old))
        conn.execute("UPDATE maintenance_windows SET target=? WHERE target=?", (new, old))
        conn.execute("UPDATE probe_observations SET target=? WHERE target=?", (new, old))
        conn.execute("UPDATE uptime_rollup SET target=? WHERE target=?", (new, old))


def clear_target_history(name: str) -> dict:
    """Drop one device's samples, alerts and uptime hours, and hand the rows back.

    The caller keeps them briefly so "Clear history" can be undone without asking the
    browser to carry the whole record, and so removing a device can restore it intact.
    """
    with get_conn() as conn:
        rows = {
            "samples": [dict(r) for r in conn.execute(
                "SELECT * FROM samples WHERE target=?", (name,)).fetchall()],
            "alerts": [dict(r) for r in conn.execute(
                "SELECT * FROM alerts WHERE target=?", (name,)).fetchall()],
            "rollups": [dict(r) for r in conn.execute(
                "SELECT * FROM uptime_rollup WHERE target=?", (name,)).fetchall()],
            "pauses": [r["ts"] for r in conn.execute("SELECT ts FROM monitoring_pauses WHERE target=?", (name,))],
        }
        conn.execute("DELETE FROM samples WHERE target=?", (name,))
        conn.execute("DELETE FROM alerts WHERE target=?", (name,))
        conn.execute("DELETE FROM uptime_rollup WHERE target=?", (name,))
        conn.execute("DELETE FROM monitoring_pauses WHERE target=?", (name,))
    return rows


def restore_target_history(name: str, snapshot: dict) -> int:
    """Put a cleared record back, ids included, so charts and reports resume where they were."""
    count = 0
    with get_conn() as conn:
        conn.executemany("INSERT OR IGNORE INTO monitoring_pauses(target, ts) VALUES(?,?)",
                         ((name, timestamp) for timestamp in snapshot.get("pauses", [])))
        for s in snapshot.get("samples") or []:
            conn.execute(
                "INSERT OR REPLACE INTO samples(id, target, ts, up, latency_ms, status_code, "
                "cpu, mem, extra) VALUES(?,?,?,?,?,?,?,?,?)",
                (s.get("id"), name, s["ts"], s["up"], s.get("latency_ms"), s.get("status_code"),
                 s.get("cpu"), s.get("mem"), s.get("extra")),
            )
            count += 1
        for a in snapshot.get("alerts") or []:
            conn.execute(
                "INSERT OR REPLACE INTO alerts(id, target, ts, kind, message, active, "
                "acknowledged_by, acknowledged_at, notification_muted) VALUES(?,?,?,?,?,?,?,?,?)",
                (a.get("id"), name, a["ts"], a["kind"], a["message"], a["active"],
                 a.get("acknowledged_by"), a.get("acknowledged_at"), a.get("notification_muted", 0)),
            )
            count += 1
        for r in snapshot.get("rollups") or []:
            conn.execute(
                "INSERT OR REPLACE INTO uptime_rollup(target, bucket, samples, up_samples, "
                "down_seconds, outages, longest_outage_s, ends_down, open_run_s) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (name, r["bucket"], r["samples"], r["up_samples"], r["down_seconds"],
                 r["outages"], r["longest_outage_s"], r["ends_down"], r["open_run_s"]),
            )
            count += 1
    return count


def seed_targets_if_empty(targets: list[dict]) -> None:
    with get_conn() as conn:
        count = conn.execute("SELECT COUNT(*) FROM targets").fetchone()[0]
    if count == 0:
        for t in targets:
            upsert_target(t)


# --- Runtime settings (editable in-app; fall back to env defaults) ---

def get_settings_overrides() -> dict:
    with get_conn() as conn:
        rows = conn.execute("SELECT key, value FROM settings").fetchall()
    out = {}
    for r in rows:
        try:
            out[r["key"]] = json.loads(r["value"])
        except json.JSONDecodeError:
            out[r["key"]] = r["value"]
    return out


def set_settings_overrides(values: dict) -> None:
    with get_conn() as conn:
        for key, value in values.items():
            conn.execute(
                "INSERT INTO settings(key, value) VALUES(?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, json.dumps(value)),
            )


# --- Notification channel config (stored as one JSON blob in `settings`) ---

def get_notification_config() -> dict | None:
    with get_conn() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key='notification_config'").fetchone()
    if not row:
        return None
    try:
        return json.loads(row["value"])
    except json.JSONDecodeError:
        return None


def set_notification_config(config: dict) -> None:
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO settings(key, value) VALUES('notification_config',?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (json.dumps(config),),
        )


# --- Single-key JSON blobs (the VMware connection + last inventory live here) ---

def read_json_key(key: str):
    """Decoded value of one `settings` row, or None when unset or unreadable."""
    with get_conn() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    if not row:
        return None
    try:
        return json.loads(row["value"])
    except json.JSONDecodeError:
        return None


def write_json_key(key: str, value) -> None:
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO settings(key, value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, json.dumps(value)),
        )


def drop_json_key(key: str) -> None:
    with get_conn() as conn:
        conn.execute("DELETE FROM settings WHERE key=?", (key,))


# --- Notification delivery log ---

def log_notification(channel: str, target: str, kind: str, message: str, ok: bool, detail: str = "") -> None:
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO notification_log(ts, channel, target, kind, message, ok, detail) VALUES(?,?,?,?,?,?,?)",
            (time.time(), channel, target, kind, message, int(ok), detail),
        )


def notification_log(limit: int = 50) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM notification_log ORDER BY ts DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


def prune_notification_log(days: int = 7) -> None:
    cutoff = time.time() - days * 86400
    with get_conn() as conn:
        conn.execute("DELETE FROM notification_log WHERE ts < ?", (cutoff,))


def insert_sample(target: str, up: bool, latency_ms=None, status_code=None, cpu=None, mem=None, extra=None) -> None:
    extra_json = json.dumps(extra) if extra is not None else None
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO samples(target, ts, up, latency_ms, status_code, cpu, mem, extra) VALUES(?,?,?,?,?,?,?,?)",
            (target, time.time(), int(up), latency_ms, status_code, cpu, mem, extra_json),
        )


def latest_samples() -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT s.* FROM samples s
            JOIN (SELECT target, MAX(ts) AS mts FROM samples GROUP BY target) m
              ON s.target = m.target AND s.ts = m.mts
            """
        ).fetchall()
    return [dict(r) for r in rows]


def latest_monitored_samples() -> list[dict]:
    """Look up the latest reading for each current target using the sample index."""
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT s.* FROM targets t
            JOIN samples s ON s.id = (
                SELECT id FROM samples WHERE target = t.name
                ORDER BY ts DESC, id DESC LIMIT 1
            )
            """
        ).fetchall()
    return [dict(r) for r in rows]


def port_inventory_devices() -> list[str]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT address AS device FROM targets WHERE type='snmp' "
            "UNION SELECT device FROM cdp_neighbors UNION SELECT device FROM lldp_neighbors "
            "UNION SELECT device FROM switch_port_notes ORDER BY device"
        )
        return [row["device"] for row in rows]


def device_interface_sample(device: str) -> dict | None:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT t.name AS target,s.ts, s.extra FROM targets t JOIN samples s ON s.id=("
            "SELECT id FROM samples WHERE target=t.name AND up=1 AND extra IS NOT NULL "
            "ORDER BY ts DESC, id DESC LIMIT 1) "
            "WHERE t.type='snmp' AND t.address=? ORDER BY s.ts DESC LIMIT 1", (device,),
        ).fetchone()
        return dict(row) if row else None


def port_notes(device: str) -> dict[str, str]:
    with get_conn() as conn:
        rows = conn.execute("SELECT port, note FROM switch_port_notes WHERE device=?", (device,))
        return {row["port"]: row["note"] for row in rows}


def save_port_note(device: str, port: str, note: str) -> None:
    with get_conn() as conn:
        if note:
            conn.execute(
                "INSERT INTO switch_port_notes(device, port, note) VALUES(?,?,?) "
                "ON CONFLICT(device, port) DO UPDATE SET note=excluded.note", (device, port, note),
            )
        else:
            conn.execute("DELETE FROM switch_port_notes WHERE device=? AND port=?", (device, port))


def history(target: str, minutes: int) -> list[dict]:
    cutoff = time.time() - minutes * 60
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT ts, up, latency_ms, status_code, cpu, mem, extra FROM samples "
            "WHERE target=? AND ts>=? ORDER BY ts ASC",
            (target, cutoff),
        ).fetchall()
    return [dict(r) for r in rows]


def prune_samples() -> None:
    cutoff = time.time() - settings.history_minutes * 60
    with get_conn() as conn:
        conn.execute("DELETE FROM samples WHERE ts < ?", (cutoff,))
        conn.execute("DELETE FROM monitoring_pauses WHERE ts < ?", (cutoff,))


def active_alerts() -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM alerts WHERE active=1 ORDER BY ts DESC").fetchall()
    return [dict(r) for r in rows]


def recent_alerts(limit: int = 50) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM alerts ORDER BY ts DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


def open_alert(target: str, kind: str, message: str) -> None:
    with get_conn() as conn:
        now = time.time()
        conn.execute(
            "INSERT INTO alerts(target, ts, kind, message, notification_muted) "
            "VALUES(?,?,?,?,EXISTS (SELECT 1 FROM maintenance_windows "
            "WHERE (target IS NULL OR target=?) AND starts_at<=? AND ends_at>?))",
            (target, now, kind, message, target, now, now),
        )


def acknowledge_alert(alert_id: int, operator: str) -> dict | None:
    with get_conn() as conn:
        conn.execute(
            "UPDATE alerts SET acknowledged_by=?, acknowledged_at=? "
            "WHERE id=? AND active=1 AND acknowledged_at IS NULL",
            (operator, time.time(), alert_id),
        )
        row = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
        return dict(row) if row else None


def maintenance_windows() -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM maintenance_windows WHERE ends_at>? ORDER BY starts_at, id",
            (time.time(),),
        )
        return [dict(row) for row in rows]


def add_maintenance(target: str | None, starts: float, ends: float, reason: str) -> int | None:
    with get_conn() as conn:
        row = conn.execute(
            "INSERT INTO maintenance_windows(target, starts_at, ends_at, reason) "
            "SELECT ?,?,?,? WHERE ? IS NULL OR EXISTS(SELECT 1 FROM targets WHERE name=?) "
            "RETURNING id",
            (target, starts, ends, reason, target, target),
        ).fetchone()
        return row["id"] if row else None


def end_maintenance(window_id: int) -> None:
    now = time.time()
    with get_conn() as conn:
        conn.execute(
            "UPDATE maintenance_windows SET ends_at=? WHERE id=? AND ends_at>?",
            (now, window_id, now),
        )


def in_maintenance(target: str) -> bool:
    now = time.time()
    with get_conn() as conn:
        return conn.execute(
            "SELECT 1 FROM maintenance_windows "
            "WHERE (target IS NULL OR target=?) AND starts_at<=? AND ends_at>? LIMIT 1",
            (target, now, now),
        ).fetchone() is not None


def save_probe_observations(location: str, observations: list[dict]) -> int:
    with get_conn() as conn:
        saved = 0
        for row in observations:
            saved += conn.execute(
                "INSERT INTO probe_observations(target, location, observed_at, up, latency_ms,source_ip,reason,last_success) "
                "SELECT name,?,?,?,?,?,?,? FROM targets WHERE name=? "
                "ON CONFLICT(target, location) DO UPDATE SET observed_at=excluded.observed_at, "
                "up=excluded.up, latency_ms=excluded.latency_ms, source_ip=excluded.source_ip, reason=excluded.reason, "
                "last_success=COALESCE(excluded.last_success,probe_observations.last_success) "
                "WHERE excluded.observed_at > probe_observations.observed_at",
                (location, row["observed_at"], row["up"], row["latency_ms"], row.get("source_ip"), row.get("reason"),
                 row["observed_at"] if row["up"] else None, row["target"]),
            ).rowcount
        return saved


def probe_observations(target: str) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT location, observed_at, up, latency_ms,source_ip,reason,last_success FROM probe_observations "
            "WHERE target=? ORDER BY location COLLATE NOCASE", (target,),
        )
        return [dict(row) for row in rows]


def resolve_alerts(target: str, kind: str) -> None:
    with get_conn() as conn:
        conn.execute("UPDATE alerts SET active=0 WHERE target=? AND kind=? AND active=1", (target, kind))


# --- Uptime / SLA rollups ---
# Raw samples are pruned after `history_minutes`, so they cannot answer "what was
# our availability last week?". We pre-aggregate each completed hour into a tiny
# rollup row that is kept for `uptime_retention_days`. This is the classic
# time-series downsampling pattern: keep raw points briefly, keep summaries forever.

def _new_bucket(bucket: int) -> dict:
    return {"bucket": bucket, "samples": 0, "up_samples": 0, "down_seconds": 0.0,
            "outages": 0, "longest_outage_s": 0.0, "ends_down": 0, "open_run_s": 0.0}


def _rollup_stream(rows: list[dict], *, carried_run: float = 0.0,
                   was_down: bool = False) -> list[dict]:
    """Summarise a time-ordered sample stream (dicts with `ts` and `up`) per hour bucket.

    A sample's state is assumed to hold until the next sample, so the gap after a failed
    check counts as downtime. Two rules keep the hour boundaries honest, and they are the
    reason this walks the whole stream instead of one hour at a time:

      * the interval between two samples belongs to the bucket holding the *earlier* one,
        so the few seconds an hour ends with are not dropped by the next hour;
      * an outage starts on an actual up->down transition, so a six-hour outage is one
        outage of six hours — not seven outages of at most one hour each.

    `carried_run` / `was_down` continue the state from an earlier window. With nothing to
    carry from, a stream that opens down counts as one outage (the state before the first
    sample is unknown, so it is treated as up).
    """
    out: list[dict] = []
    cur: dict | None = None
    prev: dict | None = None
    owner: dict | None = None  # the bucket `prev` belonged to, which owns the gap after it
    run = carried_run if was_down else 0.0
    prior_down = was_down

    def close(b: dict) -> None:
        b["ends_down"] = 1 if prev is not None and not prev["up"] else 0
        b["open_run_s"] = run if b["ends_down"] else 0.0
        # An outage still running at the hour mark is at least this long already, and
        # the report reads `longest` as a max over buckets.
        if b["ends_down"]:
            b["longest_outage_s"] = max(b["longest_outage_s"], run)

    for r in rows:
        bucket = int(r["ts"] // 3600) * 3600
        if cur is None or cur["bucket"] != bucket:
            if cur is not None:
                close(cur)
                out.append(cur)
            cur = _new_bucket(bucket)
        if r["up"] is None:
            # A pause ends the last observed state. Time after this boundary has no sample.
            if prev is not None and not prev["up"] and owner is not None:
                gap = max(0.0, r["ts"] - prev["ts"])
                owner["down_seconds"] += gap
                owner["longest_outage_s"] = max(owner["longest_outage_s"], run + gap)
            prev = owner = None
            run, prior_down = 0.0, False
            continue
        cur["samples"] += 1
        cur["up_samples"] += 1 if r["up"] else 0
        down = not r["up"]
        if prev is not None and not prev["up"]:
            gap = max(0.0, r["ts"] - prev["ts"])
            owner["down_seconds"] += gap
            run += gap
            cur["longest_outage_s"] = max(cur["longest_outage_s"], run)
            if not down:
                run = 0.0
        if down and not prior_down:
            cur["outages"] += 1
        prior_down = down
        owner, prev = cur, r
    if cur is not None:
        close(cur)
        out.append(cur)
    return out


def rollup_completed_hours() -> None:
    """Fold every finished hour still present in `samples` into `uptime_rollup`.

    Every finished hour is rewritten from one continuous pass, which both keeps the
    carry-over state correct and repairs rows written by the older per-hour maths. Once
    an hour's raw samples are pruned its summary row simply stays behind.
    """
    now_bucket = int(time.time() // 3600) * 3600
    with get_conn() as conn:
        names = [r[0] for r in conn.execute("SELECT name FROM targets")]
        for name in names:
            rows = conn.execute(
                "SELECT ts, up FROM samples WHERE target=? AND ts<? UNION ALL "
                "SELECT ts, NULL FROM monitoring_pauses WHERE target=? AND ts<? ORDER BY ts ASC",
                (name, now_bucket, name, now_bucket),
            ).fetchall()
            for a in _rollup_stream([{"ts": r["ts"], "up": r["up"]} for r in rows]):
                conn.execute(
                    "INSERT INTO uptime_rollup(target,bucket,samples,up_samples,down_seconds,outages,"
                    "longest_outage_s,ends_down,open_run_s) VALUES(?,?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(target,bucket) DO UPDATE SET "
                    "samples=excluded.samples, up_samples=excluded.up_samples, down_seconds=excluded.down_seconds, "
                    "outages=excluded.outages, longest_outage_s=excluded.longest_outage_s, "
                    "ends_down=excluded.ends_down, open_run_s=excluded.open_run_s",
                    (name, a["bucket"], a["samples"], a["up_samples"], a["down_seconds"], a["outages"],
                     a["longest_outage_s"], a["ends_down"], a["open_run_s"]),
                )


def prune_rollups() -> None:
    cutoff = int(time.time() // 3600) * 3600 - settings.uptime_retention_days * 86400
    with get_conn() as conn:
        conn.execute("DELETE FROM uptime_rollup WHERE bucket < ?", (cutoff,))


def uptime_report(hours: int, sla_target_pct: float) -> dict:
    """Availability per target over the last `hours` (completed rollups + the live partial hour)."""
    now = time.time()
    now_bucket = int(now // 3600) * 3600
    start_bucket = now_bucket - (hours - 1) * 3600
    with get_conn() as conn:
        targets = conn.execute("SELECT name, type FROM targets ORDER BY name").fetchall()
        rows_out = []
        fleet_samples = fleet_up = 0
        fleet_down = 0.0
        for t in targets:
            name = t["name"]
            roll = conn.execute(
                "SELECT bucket, samples, up_samples, down_seconds, outages, longest_outage_s, "
                "ends_down, open_run_s "
                "FROM uptime_rollup WHERE target=? AND bucket>=? AND bucket<? ORDER BY bucket",
                (name, start_bucket, now_bucket),
            ).fetchall()
            cur = conn.execute(
                "SELECT ts, up FROM samples WHERE target=? AND ts>=? UNION ALL "
                "SELECT ts, NULL FROM monitoring_pauses WHERE target=? AND ts>=? ORDER BY ts ASC",
                (name, now_bucket, name, now_bucket),
            ).fetchall()
            # A run still open at the end of the last rolled hour continues into this
            # partial hour, so seed the carry from it: otherwise a multi-hour outage
            # crossing into the current hour is counted a second time.
            prev_hour = roll[-1] if roll and roll[-1]["bucket"] == now_bucket - 3600 else None
            live = _rollup_stream(
                [{"ts": r["ts"], "up": r["up"]} for r in cur],
                carried_run=prev_hour["open_run_s"] if prev_hour else 0.0,
                was_down=bool(prev_hour["ends_down"]) if prev_hour else False,
            )
            ca = live[0] if live else _new_bucket(now_bucket)
            if cur and cur[0]["up"] is None and prev_hour and prev_hour["ends_down"]:
                previous_check = conn.execute(
                    "SELECT ts FROM samples WHERE target=? AND ts>=? AND ts<? ORDER BY ts DESC LIMIT 1",
                    (name, prev_hour["bucket"], now_bucket),
                ).fetchone()
                if previous_check:
                    # The completed rollup cannot see a pause in the current hour.
                    gap = max(0.0, cur[0]["ts"] - previous_check["ts"])
                    ca["down_seconds"] += gap
                    ca["longest_outage_s"] = max(ca["longest_outage_s"], prev_hour["open_run_s"] + gap)
            samples = sum(r["samples"] for r in roll) + ca["samples"]
            up = sum(r["up_samples"] for r in roll) + ca["up_samples"]
            down = sum(r["down_seconds"] for r in roll) + ca["down_seconds"]
            outages = sum(r["outages"] for r in roll) + ca["outages"]
            longest = max([r["longest_outage_s"] for r in roll] + [ca["longest_outage_s"]], default=0.0)
            pct = (up / samples * 100) if samples else None
            series = [
                {"t": r["bucket"], "samples": r["samples"],
                 "pct": (r["up_samples"] / r["samples"] * 100) if r["samples"] else None}
                for r in roll
            ]
            series.append({"t": now_bucket, "samples": ca["samples"],
                           "pct": (ca["up_samples"] / ca["samples"] * 100) if ca["samples"] else None})
            rows_out.append({
                "name": name, "type": t["type"], "samples": samples, "uptime_pct": pct,
                "downtime_seconds": down, "outages": outages, "longest_outage_seconds": longest,
                "sla_met": pct is not None and pct >= sla_target_pct, "hours": series,
            })
            fleet_samples += samples
            fleet_up += up
            fleet_down += down
        fleet_pct = (fleet_up / fleet_samples * 100) if fleet_samples else None
        return {
            "hours": hours, "sla_target_pct": sla_target_pct, "generated_at": now, "targets": rows_out,
            "fleet": {"uptime_pct": fleet_pct, "downtime_seconds": fleet_down, "samples": fleet_samples,
                      "meeting_sla": sum(1 for r in rows_out if r["sla_met"]), "total": len(rows_out)},
        }


# --- Subnet discovery (ping-sweep results) ---

SCAN_HISTORY_LIMIT = 200


def create_scan(cidr: str, total: int, concurrency: int = 24, timeout: int = 1) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            "INSERT INTO scans(cidr, status, total, scanned, found, started_at, concurrency, timeout) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (cidr, "running", total, 0, 0, time.time(), concurrency, timeout),
        )
        # A NOC box sweeps forever; keep the archive bounded without the operator
        # having to prune it by hand.
        conn.execute(
            "DELETE FROM scans WHERE id NOT IN (SELECT id FROM scans ORDER BY id DESC LIMIT ?)",
            (SCAN_HISTORY_LIMIT,),
        )
        return int(cur.lastrowid)


def finish_scan(scan_id: int, status: str, scanned: int, found: int,
                hosts: list[dict] | None = None, error: str | None = None) -> None:
    """Close a sweep and freeze the hosts it saw, so history survives later scans."""
    with get_conn() as conn:
        conn.execute(
            "UPDATE scans SET status=?, scanned=?, found=?, finished_at=?, error=?, hosts_json=? WHERE id=?",
            (status, scanned, found, time.time(), error,
             json.dumps(hosts) if hosts is not None else None, scan_id),
        )


def _row_to_scan(row: sqlite3.Row, with_hosts: bool = False) -> dict:
    d = {k: row[k] for k in row.keys() if k != "hosts_json"}
    try:
        hosts = json.loads(row["hosts_json"]) if row["hosts_json"] else []
    except (json.JSONDecodeError, IndexError):
        hosts = []
    if not isinstance(hosts, list):
        hosts = []
    d["host_count"] = len(hosts)
    if with_hosts:
        d["hosts"] = hosts
    return d


def latest_scan() -> dict | None:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
    return _row_to_scan(row) if row else None


def list_scans(limit: int = 50) -> list[dict]:
    """Finished and in-flight sweeps, newest first, without their host payloads."""
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [_row_to_scan(r) for r in rows]


def count_scans() -> int:
    with get_conn() as conn:
        return int(conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0])


def get_scan(scan_id: int) -> dict | None:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    return _row_to_scan(row, with_hosts=True) if row else None


def delete_scan(scan_id: int) -> dict | None:
    """Drop one archived sweep, handing it back so the UI can undo."""
    snapshot = get_scan(scan_id)
    if snapshot is None:
        return None
    with get_conn() as conn:
        conn.execute("DELETE FROM scans WHERE id=?", (scan_id,))
    return snapshot


def clear_scans() -> list[dict]:
    """Archive wipe. An in-flight sweep is not history yet, so it stays.

    Snapshot and delete share one transaction: a sweep that closes its row between the
    two would be deleted after the snapshot, leaving an archive with no Undo.
    """
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        rows = conn.execute("SELECT * FROM scans WHERE status != 'running' ORDER BY id DESC").fetchall()
        conn.execute("DELETE FROM scans WHERE status != 'running'")
    return [_row_to_scan(r, with_hosts=True) for r in rows]


def restore_scans(scans: list[dict]) -> int:
    """Put archived sweeps back with their original ids, so host links still resolve."""
    restored = 0
    with get_conn() as conn:
        for s in scans:
            try:
                scan_id = int(s.get("id"))
                started = float(s.get("started_at"))
            except (TypeError, ValueError):
                continue
            cidr = str(s.get("cidr") or "").strip()
            if not cidr:
                continue
            hosts = s.get("hosts")
            cur = conn.execute(
                "INSERT OR IGNORE INTO scans(id, cidr, status, total, scanned, found, started_at, "
                "finished_at, concurrency, timeout, error, hosts_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (scan_id, cidr, s.get("status") or "done", int(s.get("total") or 0),
                 int(s.get("scanned") or 0), int(s.get("found") or 0), started, s.get("finished_at"),
                 int(s.get("concurrency") or 24), int(s.get("timeout") or 1), s.get("error"),
                 json.dumps(hosts) if isinstance(hosts, list) else None),
            )
            restored += cur.rowcount
    return restored


def upsert_discovered_host(ip: str, hostname: str | None, latency_ms: float | None, scan_id: int) -> None:
    """Record a live address from the ping sweep.

    A sweep rarely resolves anything: printers, phones and appliances do not answer
    reverse DNS, and a busy resolver times out for whole subnets. COALESCE keeps the name
    another path already found, exactly as upsert_deep_scan does, so the Name column is
    not blanked by a sweep that simply had nothing to say.
    """
    now = time.time()
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO discovered_hosts(ip, hostname, latency_ms, scan_id, first_seen, last_seen) "
            "VALUES(?,?,?,?,?,?) ON CONFLICT(ip) DO UPDATE SET "
            "hostname=COALESCE(excluded.hostname, discovered_hosts.hostname), "
            "latency_ms=excluded.latency_ms, scan_id=excluded.scan_id, last_seen=excluded.last_seen",
            (ip, hostname, latency_ms, scan_id, now, now),
        )


def _host_rows(rows) -> list[dict]:
    out = []
    for r in rows:
        d = dict(r)
        try:
            d["open_ports"] = json.loads(d["open_ports"]) if d.get("open_ports") else []
        except json.JSONDecodeError:
            d["open_ports"] = []
        out.append(d)
    return out


def list_discovered_hosts() -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM discovered_hosts ORDER BY last_seen DESC").fetchall()
    return _host_rows(rows)


def upsert_deep_scan(ip: str, hostname: str | None, ports: list[dict], os_guess: str | None) -> None:
    """Persist nmap enrichment for a host, creating the row if the ping sweep missed it.

    Preserves any existing latency/scan_id and only overwrites hostname when nmap
    actually resolved one (COALESCE), so a prior reverse-DNS name is not lost.
    """
    now = time.time()
    ports_json = json.dumps(ports)
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO discovered_hosts(ip, hostname, latency_ms, scan_id, first_seen, last_seen, "
            "open_ports, os_guess, deep_scanned_at) VALUES(?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(ip) DO UPDATE SET hostname=COALESCE(excluded.hostname, discovered_hosts.hostname), "
            "open_ports=excluded.open_ports, os_guess=excluded.os_guess, "
            "deep_scanned_at=excluded.deep_scanned_at, last_seen=excluded.last_seen",
            (ip, hostname, None, None, now, now, ports_json, os_guess, now),
        )


def delete_discovered_host(ip: str) -> dict | None:
    """Drop one host, handing it back so the UI can undo a single-row delete too."""
    with get_conn() as conn:
        # IMMEDIATE holds the write lock across the read, so a sweep cannot rewrite this
        # row between the snapshot and the delete and have the change vanish.
        conn.execute("BEGIN IMMEDIATE")
        rows = conn.execute(
            "SELECT * FROM discovered_hosts WHERE ip=? ORDER BY last_seen DESC", (ip,)).fetchall()
        conn.execute("DELETE FROM discovered_hosts WHERE ip=?", (ip,))
    return (_host_rows(rows) or [None])[0]


def clear_discovered_hosts() -> list[dict]:
    """Empty the results table, handing back the rows so the UI can undo.

    Snapshot and delete share one transaction on purpose: a sweep still running writes
    hosts between two separate statements, and those rows would be deleted after the
    snapshot was taken — gone with no Undo. IMMEDIATE takes the write lock first, so the
    rows an operator restores are exactly the rows that were removed.
    """
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        rows = conn.execute("SELECT * FROM discovered_hosts ORDER BY last_seen DESC").fetchall()
        conn.execute("DELETE FROM discovered_hosts")
    return _host_rows(rows)


def restore_discovered_hosts(hosts: list[dict]) -> int:
    """Put a cleared snapshot back, timestamps and nmap enrichment intact.

    A host the operator re-scanned since the clear keeps its newer row.
    """
    restored = 0
    with get_conn() as conn:
        for h in hosts:
            ip = str(h.get("ip") or "").strip()
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                continue
            now = time.time()
            cur = conn.execute(
                "INSERT OR IGNORE INTO discovered_hosts(ip, hostname, latency_ms, scan_id, "
                "first_seen, last_seen, open_ports, os_guess, deep_scanned_at) VALUES(?,?,?,?,?,?,?,?,?)",
                (ip, h.get("hostname"), h.get("latency_ms"), h.get("scan_id"),
                 h.get("first_seen") or now, h.get("last_seen") or now,
                 json.dumps(h.get("open_ports") or []), h.get("os_guess"), h.get("deep_scanned_at")),
            )
            restored += cur.rowcount
    return restored


# --- CDP neighbors (read-only SNMP cache of a device's directly-connected peers) ---

def replace_cdp_neighbors(device: str, neighbors: list[dict], *, mock: bool = False) -> None:
    """Store a fresh CDP cache snapshot for one device (replace, not accumulate)."""
    now = time.time()
    with get_conn() as conn:
        conn.execute("DELETE FROM cdp_neighbors WHERE device=?", (device,))
        for n in neighbors:
            conn.execute(
                "INSERT INTO cdp_neighbors(device, local_port, neighbor_device, neighbor_port, "
                "neighbor_ip, platform, version, capabilities, seen_at, is_mock) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (device, n.get("local_port", ""), n.get("neighbor_device", ""),
                 n.get("neighbor_port", ""), n.get("neighbor_ip"), n.get("platform", ""),
                 n.get("version", ""), json.dumps(n.get("capabilities", [])), now, mock),
            )


def _neighbor_rows(rows) -> list[dict]:
    out = []
    for r in rows:
        d = dict(r)
        try:
            d["capabilities"] = json.loads(d["capabilities"])
        except json.JSONDecodeError:
            d["capabilities"] = []
        out.append(d)
    return out


def list_cdp_neighbors(device: str | None = None) -> list[dict]:
    with get_conn() as conn:
        if device:
            rows = conn.execute(
                "SELECT * FROM cdp_neighbors WHERE device=? ORDER BY local_port, neighbor_device",
                (device,)).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM cdp_neighbors ORDER BY device, local_port, neighbor_device").fetchall()
    return _neighbor_rows(rows)


def clear_cdp_neighbors() -> list[dict]:
    """Empty the CDP cache and hand the rows back for Undo, in one transaction: a query
    still finishing would otherwise add neighbors that get deleted but never returned."""
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        rows = conn.execute(
            "SELECT * FROM cdp_neighbors ORDER BY device, local_port, neighbor_device").fetchall()
        conn.execute("DELETE FROM cdp_neighbors")
    return _neighbor_rows(rows)


def restore_cdp_neighbors(neighbors: list[dict]) -> int:
    """Put a cleared CDP snapshot back. Rows re-added by a newer query win."""
    restored = 0
    with get_conn() as conn:
        for n in neighbors:
            device = str(n.get("device") or "").strip()
            local_port = str(n.get("local_port") or "").strip()
            name = str(n.get("neighbor_device") or "").strip()
            if not device or not local_port or not name:
                continue
            cur = conn.execute(
                "INSERT OR IGNORE INTO cdp_neighbors(device, local_port, neighbor_device, neighbor_port, "
                "neighbor_ip, platform, version, capabilities, seen_at, is_mock) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (device, local_port, name, str(n.get("neighbor_port") or ""), n.get("neighbor_ip"),
                 str(n.get("platform") or ""), str(n.get("version") or ""),
                 json.dumps(n.get("capabilities") or []), n.get("seen_at") or time.time(), bool(n.get("is_mock"))),
            )
            restored += cur.rowcount
    return restored


# --- LLDP neighbors (read-only SNMP cache of a device's directly-connected peers) ---

def replace_lldp_neighbors(device: str, neighbors: list[dict], *, mock: bool = False) -> None:
    """Store a fresh LLDP remote-table snapshot for one device (replace, not accumulate)."""
    now = time.time()
    with get_conn() as conn:
        conn.execute("DELETE FROM lldp_neighbors WHERE device=?", (device,))
        for n in neighbors:
            conn.execute(
                "INSERT INTO lldp_neighbors(device, local_port, neighbor_device, neighbor_port, "
                "neighbor_ip, chassis_id, sys_desc, capabilities, seen_at, is_mock) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (device, n.get("local_port", ""), n.get("neighbor_device", ""),
                 n.get("neighbor_port", ""), n.get("neighbor_ip"), n.get("chassis_id", ""),
                 n.get("sys_desc", ""), json.dumps(n.get("capabilities", [])), now, mock),
            )


def list_lldp_neighbors(device: str | None = None) -> list[dict]:
    with get_conn() as conn:
        if device:
            rows = conn.execute(
                "SELECT * FROM lldp_neighbors WHERE device=? ORDER BY local_port, neighbor_device",
                (device,)).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM lldp_neighbors ORDER BY device, local_port, neighbor_device").fetchall()
    return _neighbor_rows(rows)


def clear_lldp_neighbors() -> list[dict]:
    """Empty the LLDP cache and hand the rows back for Undo, in one transaction."""
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        rows = conn.execute(
            "SELECT * FROM lldp_neighbors ORDER BY device, local_port, neighbor_device").fetchall()
        conn.execute("DELETE FROM lldp_neighbors")
    return _neighbor_rows(rows)


def restore_lldp_neighbors(neighbors: list[dict]) -> int:
    """Put a cleared LLDP snapshot back. Rows re-added by a newer query win."""
    restored = 0
    with get_conn() as conn:
        for n in neighbors:
            device = str(n.get("device") or "").strip()
            local_port = str(n.get("local_port") or "").strip()
            name = str(n.get("neighbor_device") or "").strip()
            if not device or not local_port or not name:
                continue
            cur = conn.execute(
                "INSERT OR IGNORE INTO lldp_neighbors(device, local_port, neighbor_device, neighbor_port, "
                "neighbor_ip, chassis_id, sys_desc, capabilities, seen_at, is_mock) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (device, local_port, name, str(n.get("neighbor_port") or ""), n.get("neighbor_ip"),
                 str(n.get("chassis_id") or ""), str(n.get("sys_desc") or ""),
                 json.dumps(n.get("capabilities") or []), n.get("seen_at") or time.time(), bool(n.get("is_mock"))),
            )
            restored += cur.rowcount
    return restored


# --- Saved discovery ranges (one JSON blob in `settings`, like the topology) ---

def get_saved_ranges() -> list | None:
    with get_conn() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key='discovery_ranges'").fetchone()
    if not row:
        return None
    try:
        data = json.loads(row["value"])
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, list) else None


def get_ranges_revision() -> int:
    with get_conn() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key='discovery_ranges_rev'").fetchone()
    try:
        return int(row["value"]) if row else 0
    except (TypeError, ValueError):
        return 0


def replace_saved_ranges(ranges: list, base_rev: int | None = None) -> bool:
    """Write the list and bump its revision. False if another session wrote first.

    The whole list is replaced on every edit, so without this guard two operators
    editing at once would silently overwrite each other's ranges.
    """
    with get_conn() as conn:
        # IMMEDIATE takes the write lock before the revision is read: two operators
        # saving at once must not both read rev N and both write rev N+1.
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT value FROM settings WHERE key='discovery_ranges_rev'").fetchone()
        try:
            rev = int(row["value"]) if row else 0
        except (TypeError, ValueError):
            rev = 0
        if base_rev is not None and base_rev != rev:
            return False
        conn.execute(
            "INSERT INTO settings(key, value) VALUES('discovery_ranges',?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (json.dumps(ranges),),
        )
        conn.execute(
            "INSERT INTO settings(key, value) VALUES('discovery_ranges_rev',?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (str(rev + 1),),
        )
    return True


def set_saved_ranges(ranges: list) -> None:
    replace_saved_ranges(ranges)


def seed_saved_ranges(ranges: list) -> bool:
    """Store the first-run defaults, unless a readable list is already saved.

    The unconditional write this replaced could land after another session's first
    save, and the ranges the operator had just typed were gone with no error anywhere.
    A stored blob that cannot be read is a different case: replacing it is the only
    way the Discover panel works again.
    """
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT value FROM settings WHERE key='discovery_ranges'").fetchone()
        if row:
            try:
                if isinstance(json.loads(row["value"]), list):
                    return False
            except json.JSONDecodeError:
                pass
        rev_row = conn.execute("SELECT value FROM settings WHERE key='discovery_ranges_rev'").fetchone()
        try:
            rev = int(rev_row["value"]) if rev_row else 0
        except (TypeError, ValueError):
            rev = 0
        for key, value in (("discovery_ranges", json.dumps(ranges)), ("discovery_ranges_rev", str(rev + 1))):
            conn.execute(
                "INSERT INTO settings(key, value) VALUES(?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value),
            )
    return True


# --- Topology graph (stored as one JSON blob in `settings`, like notification config) ---

def get_topology_graph() -> dict | None:
    with get_conn() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key='topology_graph'").fetchone()
    if not row:
        return None
    try:
        return json.loads(row["value"])
    except json.JSONDecodeError:
        return None


def get_topology_revision() -> int:
    with get_conn() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key='topology_revision'").fetchone()
    try:
        return max(0, int(row[0])) if row else 0
    except (TypeError, ValueError):
        return 0


def set_topology_graph(graph: dict, *, expected_revision: int | None = None) -> bool:
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT value FROM settings WHERE key='topology_revision'").fetchone()
        try:
            current = max(0, int(row[0])) if row else 0
        except (TypeError, ValueError):
            current = 0
        if expected_revision is not None and current != expected_revision:
            return False
        revision = current + 1
        conn.execute(
            "INSERT INTO settings(key, value) VALUES('topology_graph',?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (json.dumps(graph),),
        )
        conn.execute(
            "INSERT INTO settings(key, value) VALUES('topology_revision',?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (str(revision),),
        )
    return True


def insert_topology_baseline(name: str, graph: dict) -> dict:
    created_at = time.time()
    with get_conn() as conn:
        cursor = conn.execute(
            "INSERT INTO topology_baselines(name, created_at, graph) VALUES (?, ?, ?)",
            (name, created_at, json.dumps(graph)),
        )
        return {"id": cursor.lastrowid, "name": name, "created_at": created_at}


def list_topology_baselines() -> list[dict]:
    # Ordered by save time, not id: a restored or id-reused row is not necessarily the
    # newest, and the UI labels each row with its timestamp.
    with get_conn() as conn:
        return [dict(row) for row in conn.execute(
            "SELECT id, name, created_at FROM topology_baselines ORDER BY created_at DESC, id DESC"
        )]


def get_topology_baseline(baseline_id: int) -> dict | None:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT id, name, created_at, graph FROM topology_baselines WHERE id=?", (baseline_id,)
        ).fetchone()
    if row is None:
        return None
    return {**dict(row), "graph": json.loads(row["graph"])}


def delete_topology_baseline(baseline_id: int) -> dict | None:
    """Drop one baseline, handing the whole row back so the UI can undo the delete."""
    snapshot = get_topology_baseline(baseline_id)
    if snapshot is None:
        return None
    with get_conn() as conn:
        conn.execute("DELETE FROM topology_baselines WHERE id=?", (baseline_id,))
    return snapshot


def restore_topology_baselines(baselines: list[dict]) -> int:
    """Put deleted baselines back, keeping their original names and timestamps.

    The row is inserted without an id on purpose: SQLite reuses the id of a deleted
    baseline, so a newer save may already own it. Identity is the saved content, which
    also stops a second undo from duplicating the same baseline.
    """
    restored = 0
    with get_conn() as conn:
        for b in baselines:
            name = str(b.get("name") or "").strip()
            graph = b.get("graph")
            if not name or not isinstance(graph, dict):
                continue
            created_at = b.get("created_at")
            if not isinstance(created_at, (int, float)) or created_at <= 0:
                created_at = time.time()
            payload = json.dumps(graph)
            if conn.execute(
                "SELECT 1 FROM topology_baselines WHERE name=? AND created_at=? AND graph=? LIMIT 1",
                (name, created_at, payload),
            ).fetchone():
                continue
            conn.execute(
                "INSERT INTO topology_baselines(name, created_at, graph) VALUES(?, ?, ?)",
                (name, created_at, payload),
            )
            restored += 1
    return restored
