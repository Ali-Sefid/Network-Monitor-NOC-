"""REST API consumed by the Next.js dashboard.

Targets and settings are stored in the database and editable at runtime, so the
monitor can be reconfigured for any company from the UI without a restart.
"""
import asyncio
import hmac
import json
import math
import socket
import threading
import time
from datetime import date
from uuid import UUID, uuid4
from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field, IPvAnyAddress
from .location import source_address as _source_address, target_source, failure_reason

from . import database as db
from . import bandwidth
from . import cable_history
from . import cdp
from . import discovery
from . import discovery_coverage
from . import ilo
from . import incident_replay
from . import lldp
from . import neighbor_discovery
from . import nmap_scan
from . import network_census
from . import notifications
from . import monitor_rules
from . import ports
from . import ranges
from . import runtime
from . import service_impact
from . import snmp
from . import tci_browser, tci_refresh
from . import topology
from . import vmware
from .config import settings
from .targets import validate_target

router = APIRouter(prefix="/api")


def _decode_extra(sample: dict) -> dict:
    """Turn the stored `extra` JSON string (SNMP data) back into an object."""
    raw = sample.get("extra")
    if isinstance(raw, str):
        try:
            sample["extra"] = json.loads(raw)
        except json.JSONDecodeError:
            sample["extra"] = None
    return sample


@router.get("/health")
def health():
    return {"status": "ok", "interval_seconds": runtime.get_runtime()["interval_seconds"]}


# --- Targets (read) ---

SNMP_SECRETS = ("community", "v3_auth_key", "v3_priv_key")
ILO_SECRETS = ("password",)
SNMP_CONFIG = ("transport", "protocol", "port", "v3_user", "v3_auth_protocol",
               "v3_priv_protocol", *SNMP_SECRETS)
# A hypervisor target points at a vSphere managed object; renaming it must not
# orphan it from that object.
VMWARE_CONFIG = ("kind", "moid", "instance_uuid", "hypervisor", "vm_name")

DELETED_TARGET_KEEP = 20
_deleted_targets: dict[str, dict] = {}
# A device's record is far bigger than its row, so fewer of them are held. Undo works
# while the toast is open; after that the history is gone with the rest of the buffer.
DELETED_HISTORY_KEEP = 6
_deleted_history: dict[str, dict] = {}


def _remember_history(name: str, snapshot: dict) -> None:
    _deleted_history[name] = snapshot
    while len(_deleted_history) > DELETED_HISTORY_KEEP:
        _deleted_history.pop(next(iter(_deleted_history)))


def _forget_history(name: str) -> dict | None:
    return _deleted_history.pop(name, None)


def _remember_target(target: dict) -> None:
    """Keep a deleted row, and its record, so Undo needs no credentials from the browser."""
    name = target["name"]
    with db.get_conn() as conn:
        profile = conn.execute("SELECT profile FROM device_profiles WHERE target=?", (name,)).fetchone()
        watched = [tuple(r) for r in conn.execute(
            "SELECT port, role, traffic_alerts FROM watched_ports WHERE target=?", (name,))]
    _deleted_targets[name] = {**target, "_rules": (profile[0] if profile else None, watched)}
    while len(_deleted_targets) > DELETED_TARGET_KEEP:
        _deleted_targets.pop(next(iter(_deleted_targets)))
    _remember_history(name, db.clear_target_history(name))


def _remove_target(target: dict) -> None:
    _remember_target(target)
    db.delete_target(target["name"], vm_exclusion=vmware.vm_exclusion(target))


def _history_counts(snapshot: dict) -> dict:
    return {"samples": len(snapshot.get("samples") or []),
            "alerts": len(snapshot.get("alerts") or []),
            "rollups": len(snapshot.get("rollups") or [])}


def _redact_target(t: dict) -> dict:
    """Device credentials are write-only — expose only whether one is stored."""
    out = dict(t)
    out.pop("monitoring_revision", None)
    for field in (*SNMP_SECRETS, *ILO_SECRETS):
        if field in out:
            out[f"{field}_set"] = bool(out[field])
            out[field] = ""
    return out


@router.get("/targets")
def list_targets():
    latest = {s["target"]: _decode_extra(s) for s in db.latest_monitored_samples()}
    out = []
    for t in db.list_targets():
        sample = latest.get(t["name"], {})
        out.append({**_redact_target(t), "latest": sample or None})
    return out


@router.get("/targets/{name:path}/history")
def target_history(name: str, minutes: int = 60):
    if db.get_target(name) is None:
        raise HTTPException(status_code=404, detail="Unknown target")
    minutes = max(1, min(minutes, 24 * 60))
    samples = [_decode_extra(s) for s in db.history(name, minutes)]
    return {"target": name, "minutes": minutes, "samples": samples}


@router.get("/targets/{name:path}/bandwidth")
def target_bandwidth(name: str, minutes: int = 60):
    """Per-interface in/out throughput (bps), derived from SNMP counter deltas."""
    if db.get_target(name) is None:
        raise HTTPException(status_code=404, detail="Unknown target")
    minutes = max(1, min(minutes, 24 * 60))
    samples = [_decode_extra(s) for s in db.history(name, minutes)]
    return bandwidth.bandwidth_report(name, minutes, samples)


@router.post("/targets/{name:path}/hardware-events")
async def hardware_events(name: str):
    target = db.get_target(name)
    if not target:
        raise HTTPException(404, "Unknown target")
    if target.get("paused"):
        raise HTTPException(409, "Resume monitoring before reading live events.")
    if target["type"] == "ilo" and target.get("transport") != "snmp":
        result = await ilo.collect(target, logs=True)
        if "events" in result:
            return result
        raise HTTPException(502, (result.get("extra") or {}).get("error") or "Could not read the iLO logs.")
    if target["type"] == "vmware" and target.get("kind") == "host":
        try:
            return {"events": await asyncio.to_thread(vmware.host_events, target)}
        except Exception:
            raise HTTPException(502, "Could not read host configuration events. Check the connection and read permissions.")
    raise HTTPException(422, "Import an exported log for this target.")


@router.post("/targets/{name:path}/snmp/query")
async def snmp_query(name: str, payload: dict):
    """Read-only OID explorer: one GET, or a bounded walk of a subtree.

    The host and credentials come from the stored target, so this can never be
    pointed at an arbitrary address. Only GET/GETNEXT are ever sent.
    """
    target = db.get_target(name)
    if target is None:
        raise HTTPException(status_code=404, detail="Unknown target")
    if target.get("paused"):
        raise HTTPException(status_code=409, detail="Resume monitoring before querying this target.")
    oid = str(payload.get("oid") or "")
    mode = str(payload.get("mode") or "get")
    try:
        normalized = snmp.normalize_oid(oid)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    diagnostics = {}
    if payload.get("diagnostics") is True and target.get("type") == "snmp" and target.get("transport") != "mock":
        port = int(target.get("port") or settings.snmp_port)
        diagnostics = {"collector": socket.gethostname(), "port": port,
                       "protocol": target.get("protocol") or "v2c",
                       "source_ip": await asyncio.to_thread(_source_address, target["address"], port)}
    try:
        result = await snmp.query_target(target, normalized, mode, payload.get("max_rows") or 200)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except snmp.SNMPError as exc:
        return {"ok": False, "target": name, "address": target["address"],
                "oid": normalized, "mode": mode, "rows": [], "truncated": False, **diagnostics, **exc.as_dict()}
    except Exception as exc:
        return {"ok": False, "target": name, "address": target["address"], "oid": normalized,
                "mode": mode, "rows": [], "truncated": False,
                **diagnostics, "error": "The SNMP client could not complete the request.", "error_kind": "client",
                "hint": "The SNMP client could not run — check the protocol and credentials."}
    return {"ok": True, **result, **diagnostics}


class IloCertificatePayload(BaseModel):
    address: str
    port: int | None = None
    timeout: int | None = None


@router.post("/targets/ilo/certificate")
def ilo_certificate(payload: IloCertificatePayload):
    """Inspect an iLO TLS certificate without receiving or transmitting credentials."""
    try:
        host, port = ilo.normalize_host(payload.address, payload.port)
        timeout = ilo.clean_timeout(payload.timeout or 5)
        certificate = ilo.probe_certificate(host, port, timeout)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except ilo.ILOError as exc:
        raise HTTPException(status_code=422, detail=f"{exc.message} {exc.hint}".strip())
    return {"ok": True, "address": host, "port": port, **certificate}


# --- Targets (write) ---

class MonitoringPayload(BaseModel):
    paused: bool


@router.patch("/targets/{name:path}/monitoring")
def update_target_monitoring(name: str, payload: MonitoringPayload):
    if not db.set_monitoring_paused(name, payload.paused):
        raise HTTPException(status_code=404, detail="Unknown target")
    return {"paused": payload.paused}


@router.post("/targets", status_code=201)
def create_target(payload: dict):
    try:
        target = validate_target(payload)
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    if db.get_target(target["name"]) is not None:
        raise HTTPException(status_code=409, detail=f"Target '{target['name']}' already exists.")
    db.upsert_target(target)
    return _redact_target(target)


@router.put("/targets/{name:path}")
def update_target(name: str, payload: dict):
    existing = db.get_target(name)
    if existing is None:
        raise HTTPException(status_code=404, detail="Unknown target")
    body = {**existing, **payload, "name": payload.get("name", name)}
    # Merge the stored row first; blank write-only fields still keep their saved values below.
    if (body.get("type") or existing.get("type")) == "snmp":
        for field in SNMP_CONFIG:
            if body.get(field) in (None, "") and existing.get(field) not in (None, ""):
                body[field] = existing[field]
    if existing.get("type") == "vmware":
        if body["type"] != "vmware" or body["address"] != existing["address"]:
            raise HTTPException(422, "Only the monitoring display name can be edited for a VMware target.")
        for field in VMWARE_CONFIG:
            body[field] = existing.get(field)
    if (body.get("type") or existing.get("type")) == "ilo":
        # A blank password keeps the stored credential; an empty pin still clears it.
        if body.get("password") in (None, "") and existing.get("password"):
            body["password"] = existing["password"]
        if (body.get("transport") or existing.get("transport")) == "snmp":
            for field in SNMP_CONFIG:
                if body.get(field) in (None, "") and existing.get(field) not in (None, ""):
                    body[field] = existing[field]
    try:
        target = validate_target(body)
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    if target["name"] != name and db.get_target(target["name"]) is not None:
        raise HTTPException(status_code=409, detail=f"Target '{target['name']}' already exists.")
    if target["name"] != name:
        db.rename_target(name, target["name"])  # history and uptime follow the rename
    db.upsert_target(target)
    return _redact_target(target)


# A POST action keeps DELETE /targets/{name:path} unambiguous for names ending in /history.
@router.post("/targets/{name:path}/history/clear")
def clear_target_history(name: str):
    """Clear one device's record and keep the device: the panel's "Clear history"."""
    if db.get_target(name) is None:
        raise HTTPException(status_code=404, detail="Unknown target")
    snapshot = db.clear_target_history(name)
    _remember_history(name, snapshot)
    return {"target": name, **_history_counts(snapshot)}


@router.post("/targets/{name:path}/history/restore")
def restore_target_history(name: str):
    if db.get_target(name) is None:
        raise HTTPException(status_code=404, detail="Unknown target")
    snapshot = _forget_history(name)
    if snapshot is None:
        raise HTTPException(status_code=404, detail="Nothing to restore for this target.")
    return {"target": name, "restored": db.restore_target_history(name, snapshot)}


@router.delete("/targets/{name:path}", status_code=204)
def delete_target(name: str):
    with vmware.target_changes:
        existing = db.get_target(name)
        if existing is None:
            raise HTTPException(status_code=404, detail="Unknown target")
        _remove_target(existing)
    return None


@router.post("/targets/{name:path}/restore")
def restore_target(name: str):
    with vmware.target_changes:
        if db.get_target(name) is not None:
            raise HTTPException(status_code=409, detail=f"Target '{name}' already exists.")
        snapshot = _deleted_targets.get(name)
        if snapshot is None:
            raise HTTPException(status_code=404, detail="Nothing to restore for this target — add it again.")
        exclusion = vmware.vm_exclusion(snapshot)
        if exclusion and snapshot["moid"] in vmware.monitored_map():
            raise HTTPException(status_code=409, detail="This virtual machine is already monitored.")
        snapshot = dict(snapshot)
        profile, watched = snapshot.pop("_rules", (None, []))
        db.upsert_target(snapshot)
        with db.get_conn() as conn:
            if profile:
                conn.execute("INSERT OR REPLACE INTO device_profiles VALUES(?,?)", (name, profile))
            conn.executemany("INSERT OR IGNORE INTO watched_ports(target,port,role,traffic_alerts) VALUES(?,?,?,?)",
                             ((name, *watch) for watch in watched))
        if exclusion:
            db.resume_vm(*exclusion)
        _deleted_targets.pop(name)
        history = _forget_history(name)
        restored = db.restore_target_history(name, history) if history else 0
    return {**_redact_target(snapshot), "history": restored}


# --- Runtime settings ---

class SettingsPayload(BaseModel):
    interval_seconds: int | None = None
    latency_threshold_ms: float | None = None
    down_after_samples: int | None = None
    sla_target_pct: float | None = None


@router.get("/settings")
def get_settings():
    return runtime.get_runtime()


@router.put("/settings")
def update_settings(payload: SettingsPayload):
    values = payload.model_dump(exclude_none=True)
    if "interval_seconds" in values and values["interval_seconds"] < 1:
        raise HTTPException(status_code=422, detail="interval_seconds must be >= 1")
    if "down_after_samples" in values and values["down_after_samples"] < 1:
        raise HTTPException(status_code=422, detail="down_after_samples must be >= 1")
    if "latency_threshold_ms" in values and (
        not math.isfinite(values["latency_threshold_ms"]) or values["latency_threshold_ms"] <= 0
    ):
        raise HTTPException(status_code=422, detail="latency_threshold_ms must be a finite number > 0")
    if "sla_target_pct" in values and (
        not math.isfinite(values["sla_target_pct"]) or not (0 < values["sla_target_pct"] <= 100)
    ):
        raise HTTPException(status_code=422, detail="sla_target_pct must be a finite number between 0 and 100")
    db.set_settings_overrides(values)
    return runtime.get_runtime()


# --- Alerts ---

@router.get("/alerts")
def list_alerts():
    return {"active": db.active_alerts(), "recent": db.recent_alerts()}


class AcknowledgePayload(BaseModel):
    operator: str = Field(min_length=1, max_length=100)


@router.post("/alerts/{alert_id}/acknowledge")
def acknowledge_alert(alert_id: int, payload: AcknowledgePayload):
    operator = payload.operator.strip()
    if not operator:
        raise HTTPException(422, "Enter an operator name.")
    row = db.acknowledge_alert(alert_id, operator)
    if row is None:
        raise HTTPException(404, "Alert not found.")
    if row["acknowledged_at"] is None:
        raise HTTPException(409, "The alert has already resolved.")
    return row


class MaintenancePayload(BaseModel):
    target: str | None = Field(default=None, max_length=200)
    starts_at: float = Field(allow_inf_nan=False)
    ends_at: float = Field(allow_inf_nan=False)
    reason: str = Field(min_length=1, max_length=300)


@router.get("/maintenance")
def list_maintenance():
    return db.maintenance_windows()


@router.post("/maintenance", status_code=201)
def create_maintenance(payload: MaintenancePayload):
    reason = payload.reason.strip()
    if not reason or payload.ends_at <= max(payload.starts_at, time.time()):
        raise HTTPException(422, "Enter a reason and an end time after both the start and the current time.")
    window_id = db.add_maintenance(payload.target, payload.starts_at, payload.ends_at, reason)
    if window_id is None:
        raise HTTPException(404, "Target not found.")
    return {"id": window_id}


@router.delete("/maintenance/{window_id}", status_code=204)
def end_maintenance(window_id: int):
    db.end_maintenance(window_id)


def _require_local_calendar_browser(request: Request):
    # This optional feature opens a window on the machine running the collector.
    origins = {"http://localhost:3000", "http://127.0.0.1:3000"}
    if (not request.client or request.client.host not in {"127.0.0.1", "::1"}
            or request.url.hostname not in {"localhost", "127.0.0.1", "::1"}
            or request.headers.get("origin") not in origins):
        raise HTTPException(403, "Use the local Aurora dashboard to connect to the TCI portal.")


class TCIOpen(BaseModel):
    entry_id: UUID | None = None


@router.post("/calendar/tci/session")
async def open_tci_session(request: Request, payload: TCIOpen):
    _require_local_calendar_browser(request)
    entry_id = str(payload.entry_id) if payload.entry_id else None
    if entry_id and not tci_refresh.enabled(tci_refresh.get_entry(entry_id)):
        raise HTTPException(409, "Save the TCI entry with daily refresh enabled first.")
    try:
        return {"session": await tci_browser.portal.open(entry_id)}
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from None
    except Exception:
        raise HTTPException(502, "Could not open the TCI portal. Check that Google Chrome is installed and the portal is reachable.") from None


class TCISession(BaseModel):
    session: str = Field(min_length=30, max_length=80)


@router.post("/calendar/tci/preview")
async def preview_tci_session(request: Request, payload: TCISession):
    _require_local_calendar_browser(request)
    try:
        preview, _ = await tci_browser.portal.preview(payload.session)
        return preview
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from None
    except Exception:
        raise HTTPException(502, "Could not read the TCI fields. Reopen the service details and try again.") from None


@router.post("/calendar/tci/confirm", status_code=204)
async def confirm_tci_session(request: Request, payload: TCISession):
    _require_local_calendar_browser(request)
    try:
        preview, entry_id = await tci_browser.portal.confirmed_preview(payload.session)
        if not entry_id or not tci_refresh.record(entry_id, "current", preview=preview):
            raise HTTPException(409, "Daily refresh is no longer enabled for this entry.")
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from None
    except ImportError:
        raise HTTPException(503, "Install the updated optional TCI dependencies.") from None
    await tci_browser.portal.close(payload.session)


@router.post("/calendar/tci/close", status_code=204)
async def close_tci_session(request: Request, payload: TCISession):
    _require_local_calendar_browser(request)
    await tci_browser.portal.close(payload.session)


class CalendarEntry(BaseModel):
    category: Literal["internet", "vpn", "internal"] = "internet"
    name: str = Field(min_length=1, max_length=80)
    provider: str = Field(default="", max_length=80)
    starts_on: date | None = None
    notes: str = Field(default="", max_length=1000)
    expires_on: date
    reset_on: date | None = None
    remaining_gb: float | None = Field(default=None, ge=0, allow_inf_nan=False)
    low_gb: float | None = Field(default=None, ge=0, allow_inf_nan=False)
    checked_on: date | None = None
    archived: bool = False
    auto_refresh: bool = False
    pinned: bool = False
    total_gb: float | None = Field(default=None, gt=0, allow_inf_nan=False)


@router.get("/calendar/entries")
def calendar_entries():
    with db.get_conn() as conn:
        return [{"id": row["id"], "category": "internet", **json.loads(row["data"])}
                for row in conn.execute("SELECT id,data FROM isp_subscriptions")]


@router.post("/calendar/entries", status_code=201)
@router.put("/calendar/entries/{subscription_id}")
def save_calendar_entry(payload: CalendarEntry, subscription_id: UUID | None = None):
    name = payload.name.strip()
    if not name:
        raise HTTPException(422, "Enter a service name.")
    if payload.remaining_gb is not None and payload.checked_on is None:
        raise HTTPException(422, "Enter the date you checked the traffic balance.")
    if payload.category == "internet" and payload.provider not in {"TCI", "Shatel", "Asiatech", "Pishgaman", "Irancell", "Other"}:
        raise HTTPException(422, "Choose an internet provider.")
    if payload.category != "internet" and any(v is not None for v in
            (payload.reset_on, payload.remaining_gb, payload.low_gb, payload.checked_on)):
        raise HTTPException(422, "Traffic balance fields apply to Internet subscriptions.")
    if payload.auto_refresh and (payload.provider != "TCI" or payload.category != "internet"):
        raise HTTPException(422, "Daily browser refresh is available for TCI Internet subscriptions.")
    if payload.category != "internet" and payload.total_gb is not None:
        raise HTTPException(422, "Plan allowance applies to Internet subscriptions.")
    if payload.starts_on and payload.starts_on > payload.expires_on:
        raise HTTPException(422, "The start date must be on or before the renewal date.")
    key = str(subscription_id or uuid4())
    data = {**payload.model_dump(mode="json"), "name": name}
    with db.get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT data FROM isp_subscriptions WHERE id=?", (key,)).fetchone()
        previous = json.loads(row[0]) if row else {}
        if tci_refresh.enabled(data):
            data["refresh_status"] = previous.get("refresh_status") or "sign_in"
            data["last_refresh_attempt"] = previous.get("last_refresh_attempt")
        encoded = json.dumps(data)
        if subscription_id is None:
            conn.execute("INSERT INTO isp_subscriptions(id,data) VALUES(?,?)", (key, encoded))
        elif not conn.execute("UPDATE isp_subscriptions SET data=? WHERE id=?", (encoded, key)).rowcount:
            raise HTTPException(404, "Subscription not found.")
    return {"id": key, **data}


class CalendarPin(BaseModel):
    pinned: bool


@router.patch("/calendar/entries/{subscription_id}/pin")
def pin_calendar_entry(subscription_id: UUID, payload: CalendarPin):
    key = str(subscription_id)
    with db.get_conn() as conn:
        row = conn.execute(
            "UPDATE isp_subscriptions SET data=json_patch(data, ?) WHERE id=? RETURNING data",
            (json.dumps({"pinned": payload.pinned}), key),
        ).fetchone()
        if not row:
            raise HTTPException(404, "Subscription not found.")
        return {"id": key, "category": "internet", **json.loads(row["data"])}


class MonitoringProfile(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    failures: int = Field(ge=1, le=100)
    latency: float = Field(gt=0, le=60000, allow_inf_nan=False)
    utilization: float = Field(gt=0, le=100, allow_inf_nan=False)
    mbps: float = Field(gt=0, le=1000000, allow_inf_nan=False)
    duration: int = Field(ge=1, le=86400)


@router.get("/monitoring-profiles")
def monitoring_profiles():
    return monitor_rules.profiles()


@router.put("/monitoring-profiles")
def save_monitoring_profile(profile: MonitoringProfile):
    name = profile.name.strip()
    if not name:
        raise HTTPException(422, "Enter a profile name.")
    with db.monitoring_changes, db.get_conn() as conn:
        conn.execute("INSERT INTO monitoring_profiles VALUES(?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET "
                     "failures=excluded.failures,latency=excluded.latency,utilization=excluded.utilization,"
                     "mbps=excluded.mbps,duration=excluded.duration",
                     (name, profile.failures, profile.latency, profile.utilization, profile.mbps, profile.duration))
        conn.execute("UPDATE watched_ports SET in_since=NULL,out_since=NULL WHERE target IN "
                     "(SELECT target FROM device_profiles WHERE profile=?)", (name,))
    return monitor_rules.profiles()


class ProfileAssignment(BaseModel):
    profile: str | None = None
    targets: list[str] = Field(min_length=1, max_length=1024)


@router.put("/monitoring-profiles/assignment")
def assign_monitoring_profile(payload: ProfileAssignment):
    with db.monitoring_changes, db.get_conn() as conn:
        if payload.profile is not None and not conn.execute("SELECT 1 FROM monitoring_profiles WHERE name=?", (payload.profile,)).fetchone():
            raise HTTPException(404, "Unknown profile.")
        for name in set(payload.targets):
            if not conn.execute("SELECT 1 FROM targets WHERE name=?", (name,)).fetchone():
                raise HTTPException(404, "A selected target no longer exists.")
            conn.execute("DELETE FROM device_profiles WHERE target=?", (name,))
            if payload.profile is not None:
                conn.execute("INSERT INTO device_profiles VALUES(?,?)", (name, payload.profile))
            conn.execute("UPDATE watched_ports SET in_since=NULL,out_since=NULL WHERE target=?", (name,))
    return monitor_rules.profiles()


class PortWatch(BaseModel):
    device: str
    target: str
    port: str = Field(min_length=1, max_length=255)
    enabled: bool
    role: Literal["WAN", "LAN", "PPPoE", "VPN", "Uplink", "Trunk", "Management", "Other"] | None = None
    traffic_alerts: bool | None = None


@router.put("/switch-ports/watch", status_code=204)
def watch_port(payload: PortWatch):
    with db.monitoring_changes:
        key = ports.port_key(payload.port)
        if not any(r["key"] == key and r["monitor_target"] == payload.target for r in ports.inventory(payload.device)):
            raise HTTPException(409, "Refresh the inventory and select a reported SNMP interface.")
        with db.get_conn() as conn:
            if payload.enabled:
                conn.execute(
                    "INSERT INTO watched_ports(target,port,role,traffic_alerts) VALUES(?,?,COALESCE(?,'Uplink'),COALESCE(?,1)) "
                    "ON CONFLICT(target,port) DO UPDATE SET role=COALESCE(?,role), traffic_alerts=COALESCE(?,traffic_alerts)",
                    (payload.target, key, payload.role, payload.traffic_alerts, payload.role, payload.traffic_alerts),
                )
                if payload.traffic_alerts is False:
                    conn.execute("UPDATE watched_ports SET in_since=NULL,out_since=NULL WHERE target=? AND port=?",
                                 (payload.target, key))
                    conn.execute("UPDATE alerts SET active=0 WHERE target=? AND kind IN (?,?)",
                                 (payload.target, f"port:{key}:in", f"port:{key}:out"))
            else:
                conn.execute("DELETE FROM watched_ports WHERE target=? AND port=?", (payload.target, key))
                conn.execute("UPDATE alerts SET active=0 WHERE target=? AND kind IN (?,?,?)",
                             (payload.target, *(f"port:{key}:{metric}" for metric in ("link","in","out"))))


class PortNotePayload(BaseModel):
    device: str = Field(min_length=1, max_length=255)
    port: str = Field(min_length=1, max_length=255)
    note: str = Field(max_length=2000)


@router.get("/switch-ports/devices")
def switch_devices():
    return db.port_inventory_devices()


@router.get("/switch-ports")
def switch_ports(device: str):
    return ports.inventory(device) if device.strip() else []


@router.put("/switch-ports/note", status_code=204)
def update_port_note(payload: PortNotePayload):
    device, key = payload.device.strip(), ports.port_key(payload.port)
    if not device or not key:
        raise HTTPException(422, "A device and port are required.")
    if key not in {row["key"] for row in ports.inventory(device)}:
        raise HTTPException(404, "Port not found.")
    db.save_port_note(device, key, payload.note.strip())


class ProbeObservation(BaseModel):
    source_ip: IPvAnyAddress | None = None
    reason: str | None = Field(default=None, max_length=80)
    target: str = Field(min_length=1, max_length=512)
    observed_at: float = Field(allow_inf_nan=False)
    up: bool
    latency_ms: float | None = Field(default=None, ge=0, le=3_600_000, allow_inf_nan=False)


class ProbeReport(BaseModel):
    location: str = Field(min_length=1, max_length=64)
    observations: list[ProbeObservation] = Field(min_length=1, max_length=64)


@router.post("/probe-observations")
def report_probe_observations(payload: ProbeReport, request: Request):
    if not settings.probe_tokens:
        raise HTTPException(404, "Location reporting is disabled.")
    if request.url.scheme != "https" and (not request.client or request.client.host not in {"127.0.0.1", "::1"}):
        raise HTTPException(403, "Location reporting requires HTTPS.")
    expected = settings.probe_tokens.get(payload.location, "")
    scheme, _, supplied = request.headers.get("Authorization", "").partition(" ")
    if (len(expected) < 32 or scheme.lower() != "bearer"
            or not hmac.compare_digest(supplied.encode(), expected.encode())):
        raise HTTPException(401, "Invalid location credentials.")
    now = time.time()
    if any(not now - 300 <= row.observed_at <= now + 30 for row in payload.observations):
        raise HTTPException(422, "Observation timestamps must be current. Check the reporting machine's clock.")
    if len({row.target for row in payload.observations}) != len(payload.observations):
        raise HTTPException(422, "Send one observation per target.")
    return {"saved": db.save_probe_observations(payload.location, [row.model_dump(mode="json") for row in payload.observations])}


@router.get("/probe-observations")
def list_probe_observations(target: str, include_local: bool = False):
    now = time.time()
    rows = db.probe_observations(target)
    by_location = {row["location"]: row for row in rows}
    result = []
    for location, token in sorted(settings.probe_tokens.items()):
        if len(token) < 32:
            continue
        row = by_location.get(location)
        result.append({**row, "stale": now - row["observed_at"] > 180} if row else {
            "location": location, "up": None, "observed_at": None, "latency_ms": None, "stale": False,
        })
    if include_local and (device := db.get_target(target)):
        with db.get_conn() as conn:
            latest = conn.execute("SELECT * FROM samples WHERE target=? ORDER BY ts DESC,id DESC LIMIT 1", (target,)).fetchone()
            last_up = conn.execute("SELECT MAX(ts) FROM samples WHERE target=? AND up=1", (target,)).fetchone()[0]
        sample = _decode_extra(dict(latest)) if latest else None
        result.insert(0, {"location": "This server", "local": True, "up": sample["up"] if sample else None,
                          "observed_at": sample["ts"] if sample else None, "last_success": last_up,
                          "source_ip": target_source(device) if result and not device.get("paused") else None,
                          "reason": failure_reason(sample, device["type"]) if sample else None,
                          "latency_ms": sample["latency_ms"] if sample else None,
                          "stale": bool(sample and now - sample["ts"] > 180)})
    return result


# --- Uptime / SLA reporting ---

@router.get("/uptime")
def uptime(hours: int = 24):
    hours = max(1, min(hours, 24 * 30))
    return db.uptime_report(hours, runtime.get_runtime()["sla_target_pct"])


# --- Notification channels ("alerting that reaches you") ---

@router.get("/notifications")
def get_notifications():
    return {"config": notifications.get_config(redact=True), "log": db.notification_log(60)}


@router.put("/notifications")
def update_notifications(payload: dict):
    try:
        config = notifications.save_config(payload)
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return {"config": config, "log": db.notification_log(60)}


class TestPayload(BaseModel):
    channel: str


@router.post("/notifications/test")
def test_notification(payload: TestPayload):
    try:
        return notifications.send_test(payload.channel)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


# --- Subnet discovery (ping sweep) ---

class DiscoverPayload(BaseModel):
    cidr: str
    concurrency: int | None = None
    timeout: int | None = None
    allow_public: bool = False


@router.post("/discovery")
async def start_discovery(payload: DiscoverPayload):
    try:
        return await discovery.start_scan(
            payload.cidr,
            payload.concurrency or discovery.DEFAULT_CONCURRENCY,
            payload.timeout or discovery.DEFAULT_TIMEOUT,
            allow_public=payload.allow_public,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@router.get("/discovery")
def get_discovery():
    return discovery.status()


class NeighborDiscoveryPayload(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    address: IPvAnyAddress
    authorized: Literal[True]


@router.get("/discovery/neighbors")
def get_local_neighbors():
    return neighbor_discovery.status()


@router.post("/discovery/neighbors")
def find_local_neighbors(payload: NeighborDiscoveryPayload):
    try:
        return neighbor_discovery.find_neighbors(payload.name, str(payload.address))
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(409, str(exc)) from exc


class CensusImport(BaseModel):
    range: str = Field(max_length=100)
    csv: str = Field(max_length=network_census.MAX_CSV)


class CensusOwner(BaseModel):
    range: str = Field(max_length=100)
    mac: str = Field(max_length=30)
    owner: str = Field(max_length=120)


@router.get("/discovery/census")
def census_snapshot(range: str):
    try:
        return network_census.get(range)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@router.post("/discovery/census")
def import_census(payload: CensusImport):
    try:
        return network_census.import_csv(payload.range, payload.csv)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@router.put("/discovery/census/owner")
def save_census_owner(payload: CensusOwner):
    try:
        return network_census.set_owner(payload.range, payload.mac, payload.owner.strip())
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@router.get("/discovery/cable-moves")
def cable_moves():
    return cable_history.get()


@router.get("/discovery/coverage")
def get_discovery_coverage(range: str):
    try:
        return discovery_coverage.report(range)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@router.post("/discovery/cable-moves")
def capture_neighbor_locations():
    try:
        return cable_history.capture()
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@router.post("/discovery/cancel")
def cancel_discovery():
    return discovery.cancel()


@router.delete("/discovery/hosts")
def clear_discovered():
    """Empty the results table. The removed rows come back so the UI can undo."""
    return {"hosts": discovery.clear_hosts()}


@router.post("/discovery/hosts/restore")
def restore_discovered(payload: dict):
    hosts = payload.get("hosts")
    if not isinstance(hosts, list):
        raise HTTPException(status_code=422, detail="Expected {'hosts': [...]} from a cleared list.")
    return {"restored": discovery.restore_hosts([h for h in hosts if isinstance(h, dict)])}


@router.delete("/discovery/hosts/{ip}")
def delete_discovered(ip: str):
    """Remove one host. The row comes back so the UI can offer Undo."""
    removed = discovery.delete_host(ip)
    if removed is None:
        raise HTTPException(status_code=404, detail="That host is no longer in the discovery table.")
    return {"host": removed}


# --- Sweep history (every finished run, with the hosts it saw at the time) ---

@router.get("/discovery/scans")
def get_scan_history(limit: int = 50):
    return discovery.history(max(1, min(limit, 200)))


@router.get("/discovery/scans/{scan_id}")
def get_scan_detail(scan_id: int):
    scan = discovery.scan_detail(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="That sweep is no longer in the history.")
    return scan


@router.get("/discovery/scans/{scan_id}/compare")
def compare_scan(scan_id: int, earlier: int):
    previous = get_scan_detail(earlier)
    current = get_scan_detail(scan_id)
    try:
        return discovery.compare_sweeps(previous, current)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.delete("/discovery/scans")
def clear_scan_history():
    """Empty the archive. The removed runs come back so the UI can undo."""
    return {"scans": discovery.clear_history()}


@router.post("/discovery/scans/restore")
def restore_scan_history(payload: dict):
    scans = payload.get("scans")
    if not isinstance(scans, list):
        raise HTTPException(status_code=422, detail="Expected {'scans': [...]} from a cleared history.")
    return {"restored": discovery.restore_history([s for s in scans if isinstance(s, dict)])}


@router.delete("/discovery/scans/{scan_id}")
def delete_scan(scan_id: int):
    try:
        removed = discovery.delete_scan(scan_id)
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    if removed is None:
        raise HTTPException(status_code=404, detail="That sweep is no longer in the history.")
    return {"scan": removed}


# --- Saved discovery ranges (the operator's editable preset list) ---

class SavedRangePayload(BaseModel):
    id: str | None = None
    label: str = ""
    cidr: str


class SavedRangesPayload(BaseModel):
    ranges: list[SavedRangePayload]
    base_rev: int | None = None


@router.get("/discovery/ranges")
def get_saved_ranges():
    return {"ranges": ranges.get_ranges(), "rev": ranges.get_revision()}


@router.put("/discovery/ranges")
def put_saved_ranges(payload: SavedRangesPayload):
    try:
        saved = ranges.save_ranges([r.model_dump() for r in payload.ranges], payload.base_rev)
    except ranges.StaleRangesError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return {"ranges": saved, "rev": ranges.get_revision()}


# --- Deep-scan discovery (opt-in nmap port/service/OS enrichment) ---

class DeepScanPayload(BaseModel):
    cidr: str
    top_ports: int | None = None
    service_detection: bool = True
    os_detection: bool = False
    timing: int | None = None
    mock: bool = False
    timeout: int | None = None
    allow_public: bool = False
    hosts: list[str] | None = None


@router.post("/discovery/deepscan")
async def start_deep_scan(payload: DeepScanPayload):
    try:
        return await nmap_scan.start_deep_scan(
            payload.cidr,
            top_ports=payload.top_ports or nmap_scan.DEFAULT_TOP_PORTS,
            service_detection=payload.service_detection,
            os_detection=payload.os_detection,
            timing=payload.timing if payload.timing is not None else nmap_scan.DEFAULT_TIMING,
            mock=payload.mock,
            timeout=payload.timeout,
            allow_public=payload.allow_public,
            hosts=payload.hosts,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except nmap_scan.NmapUnavailableError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@router.post("/discovery/deepscan/cancel")
def cancel_deep_scan():
    return nmap_scan.cancel()


@router.get("/discovery/deepscan")
def get_deep_scan():
    return {"deep_scan": nmap_scan.status(), "nmap_available": nmap_scan.nmap_available()}


# --- iLO device discovery (one management controller, read only) ---
# Two approaches: HPE enterprise MIBs over SNMP, or Redfish over HTTPS. Both are
# GET-only; nothing is saved until the operator promotes the device to a target.

class IloProbePayload(BaseModel):
    device: str
    approach: str = "snmp"
    community: str | None = None
    protocol: str | None = None
    v3_user: str | None = None
    v3_auth_protocol: str | None = None
    v3_auth_key: str | None = None
    v3_priv_protocol: str | None = None
    v3_priv_key: str | None = None
    port: int | None = None
    username: str | None = None
    password: str | None = None
    tls_pin: str | None = None
    mock: bool = False
    timeout: int | None = None
    allow_public: bool = False


@router.post("/discovery/ilo")
async def probe_ilo(payload: IloProbePayload):
    approach = (payload.approach or "snmp").strip().lower()
    if approach not in ("snmp", "redfish"):
        raise HTTPException(status_code=422, detail="iLO approach must be 'snmp' or 'redfish'.")
    spec = (payload.device or "").strip()
    try:
        hosts = discovery.parse_network(spec)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    if len(hosts) != 1:
        raise HTTPException(status_code=422,
                            detail="iLO discovery reads one management address at a time.")
    if not payload.allow_public and not discovery.spec_is_private(spec):
        raise HTTPException(
            status_code=422,
            detail=f"{discovery.spec_label(spec)} is not a private range. Only query devices you "
                   "manage — tick 'allow public range' if you are authorized to query it.")
    target = {
        "name": f"ilo-probe-{spec}", "type": "ilo", "address": spec,
        "transport": "mock" if payload.mock else approach,
        "port": payload.port, "timeout": payload.timeout or 8,
        "community": payload.community or "", "protocol": payload.protocol or "v2c",
        "v3_user": payload.v3_user or "", "v3_auth_protocol": payload.v3_auth_protocol or "none",
        "v3_auth_key": payload.v3_auth_key or "", "v3_priv_protocol": payload.v3_priv_protocol or "none",
        "v3_priv_key": payload.v3_priv_key or "",
        "username": payload.username or "", "password": payload.password or "",
        "tls_pin": payload.tls_pin or "",
    }
    try:
        target = validate_target(target)
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    # poll_target owns an asyncio.run, so it must not run on the API's loop.
    result = await asyncio.to_thread(ilo.poll_target, target)
    return {"device": spec, "approach": approach, "mock": payload.mock, **result}


# --- CDP neighbor discovery (read-only SNMP CISCO-CDP-MIB query of a device or range) ---

class CDPPayload(BaseModel):
    device: str
    community: str | None = None
    port: int | None = None
    mock: bool = False
    timeout: int | None = None
    allow_public: bool = False


@router.post("/discovery/cdp")
async def start_cdp(payload: CDPPayload):
    try:
        return await cdp.start_cdp_scan(
            payload.device,
            community=payload.community,
            port=payload.port,
            mock=payload.mock,
            timeout=payload.timeout or cdp.DEFAULT_TIMEOUT,
            allow_public=payload.allow_public,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@router.post("/discovery/cdp/cancel")
async def cancel_cdp():
    # async so the cancel runs on the event loop that owns the query task.
    return await cdp.cancel()


@router.get("/discovery/cdp")
def get_cdp():
    return {"cdp": cdp.status(), "neighbors": db.list_cdp_neighbors()}


@router.delete("/discovery/cdp/neighbors")
def clear_cdp():
    """Empty the CDP table. The removed rows come back so the UI can undo."""
    return {"neighbors": db.clear_cdp_neighbors()}


@router.post("/discovery/cdp/neighbors/restore")
def restore_cdp(payload: dict):
    rows = payload.get("neighbors")
    if not isinstance(rows, list):
        raise HTTPException(status_code=422, detail="Expected {'neighbors': [...]} from a cleared list.")
    return {"restored": db.restore_cdp_neighbors([n for n in rows if isinstance(n, dict)])}


# --- LLDP neighbor discovery (read-only SNMP LLDP-MIB query of a device or range) ---

class LLDPPayload(BaseModel):
    device: str
    community: str | None = None
    port: int | None = None
    mock: bool = False
    timeout: int | None = None
    allow_public: bool = False


@router.post("/discovery/lldp")
async def start_lldp(payload: LLDPPayload):
    try:
        return await lldp.start_lldp_scan(
            payload.device,
            community=payload.community,
            port=payload.port,
            mock=payload.mock,
            timeout=payload.timeout or lldp.DEFAULT_TIMEOUT,
            allow_public=payload.allow_public,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@router.post("/discovery/lldp/cancel")
async def cancel_lldp():
    # async so the cancel runs on the event loop that owns the query task.
    return await lldp.cancel()


@router.get("/discovery/lldp")
def get_lldp():
    return {"lldp": lldp.status(), "neighbors": db.list_lldp_neighbors()}


@router.delete("/discovery/lldp/neighbors")
def clear_lldp():
    """Empty the LLDP table. The removed rows come back so the UI can undo."""
    return {"neighbors": db.clear_lldp_neighbors()}


@router.post("/discovery/lldp/neighbors/restore")
def restore_lldp(payload: dict):
    rows = payload.get("neighbors")
    if not isinstance(rows, list):
        raise HTTPException(status_code=422, detail="Expected {'neighbors': [...]} from a cleared list.")
    return {"restored": db.restore_lldp_neighbors([n for n in rows if isinstance(n, dict)])}


# --- Hypervisor monitoring (ESXi / vCenter, read-only over the vSphere API) ---

class VMwareConnectPayload(BaseModel):
    host: str
    port: int | None = None
    user: str = ""
    password: str = ""
    approve: str | None = None
    mock: bool = False
    monitor_hosts: bool = False


class VMwareMonitorPayload(BaseModel):
    moids: list[str]


class VMwareRefreshPayload(BaseModel):
    mock: bool | None = None


@router.post("/vmware/connect")
async def vmware_connect(payload: VMwareConnectPayload):
    """Add or re-check one ESXi / vCenter management endpoint.

    A first contact never logs in: it returns the SHA-256 fingerprint and waits for
    `approve` to carry the operator's decision, because vSphere certificates are
    self-signed and a saved credential must not go to an unverified peer.
    """
    try:
        return await vmware.connect(
            payload.host, payload.port, payload.user, payload.password,
            approve=payload.approve, mock=payload.mock,
            monitor_hosts=payload.monitor_hosts)
    except vmware.VMwareError as exc:
        # 200 + a diagnosis, like the OID explorer: the reason is the useful part.
        return {"status": "failed", **exc.as_dict()}
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.get("/vmware")
def get_vmware():
    """Endpoint state, the last inventory read, and any refresh in progress."""
    return vmware.get_inventory()


@router.post("/vmware/refresh")
async def start_vmware_refresh(payload: VMwareRefreshPayload | None = None):
    try:
        return await vmware.start_refresh(mock=payload.mock if payload else None)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@router.post("/vmware/refresh/cancel")
async def cancel_vmware_refresh():
    # async so the cancel lands on the event loop that owns the read task.
    return await vmware.cancel()


@router.post("/vmware/vms/monitor")
def monitor_vmware_vms(payload: VMwareMonitorPayload):
    """Promote picked VMs to targets, so alerts/uptime/history/topology cover them."""
    try:
        return vmware.monitor_vms(payload.moids)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.post("/vmware/hosts/monitor")
def monitor_vmware_hosts(payload: VMwareMonitorPayload):
    """Promote picked ESXi hosts to targets — the host card's own Monitor button."""
    try:
        return vmware.monitor_hosts(payload.moids)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.post("/vmware/unmonitor")
def unmonitor_vmware(payload: VMwareMonitorPayload):
    """Stop monitoring hypervisor objects. Their targets go, vSphere objects never do."""
    with vmware.target_changes:
        try:
            rows, refused = vmware.targets_by_moid(payload.moids)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))
        removed = []
        for row in rows:
            _remove_target(row)
            removed.append(row["name"])
    return {"removed": removed, "refused": refused, "targets": removed}


@router.delete("/vmware")
def delete_vmware(remove_targets: bool = True):
    """Forget the endpoint. `remove_targets` also drops the hypervisor targets it owns —
    without a login they can only ever read as down."""
    with vmware.target_changes:
        return vmware.disconnect(remove_targets=remove_targets)


@router.post("/vmware/restore")
def restore_vmware():
    """Undo a disconnect from the server-side tombstone. There is no body on purpose:
    the forgotten row holds the vSphere password, which must never cross the wire."""
    with vmware.target_changes:
        return vmware.restore()


# --- Topology / rack map ---

_topology_lock = threading.RLock()


def _topology_result(graph: dict) -> dict:
    return {**graph, "revision": db.get_topology_revision()}


@router.get("/topology")
def get_topology():
    with _topology_lock:
        return _topology_result(topology.get_graph())


@router.get("/topology/replay")
def get_incident_replay():
    return incident_replay.last_hour()


class ServicePayload(BaseModel):
    name: str = Field(max_length=100)
    owner: str = Field(default="", max_length=120)
    targets: list[str] = Field(min_length=1, max_length=1024)


class ServiceArchive(BaseModel):
    archived: bool


@router.get("/topology/services")
def topology_services():
    return service_impact.get()


@router.post("/topology/services")
@router.put("/topology/services/{service_id}")
def save_topology_service(payload: ServicePayload, service_id: int | None = None):
    try:
        return service_impact.save(service_id, payload.name, payload.owner, payload.targets)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc


@router.put("/topology/services/{service_id}/archived")
def archive_topology_service(service_id: int, payload: ServiceArchive):
    try:
        return service_impact.set_archived(service_id, payload.archived)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc


@router.put("/topology")
def put_topology(payload: dict):
    revision = payload.get("revision")
    if revision is not None and (isinstance(revision, bool) or not isinstance(revision, int)):
        raise HTTPException(status_code=422, detail="Topology revision must be an integer.")
    try:
        with _topology_lock:
            return _topology_result(topology.save_graph(payload, expected_revision=revision))
    except topology.TopologyConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/topology/auto")
def auto_topology(payload: dict | None = None):
    include = bool((payload or {}).get("include_discovered"))
    with _topology_lock:
        return _topology_result(topology.auto_graph(include))


@router.delete("/topology")
def delete_topology():
    with _topology_lock:
        return _topology_result(topology.clear_graph())


class TopologyBaselinePayload(BaseModel):
    name: str


@router.get("/topology/baselines")
def list_topology_baselines():
    return db.list_topology_baselines()


@router.post("/topology/baselines", status_code=201)
def save_topology_baseline(payload: TopologyBaselinePayload):
    try:
        return topology.save_baseline(payload.name)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/topology/baselines/{baseline_id}/compare")
def compare_topology_baseline(baseline_id: int, site: str | None = None):
    report = topology.compare_baseline(baseline_id, site)
    if report is None:
        raise HTTPException(status_code=404, detail="Unknown topology baseline")
    return report


@router.delete("/topology/baselines/{baseline_id}")
def delete_topology_baseline(baseline_id: int):
    """Delete a baseline, returning the row so the UI can offer a one-click undo."""
    snapshot = db.delete_topology_baseline(baseline_id)
    if snapshot is None:
        raise HTTPException(status_code=404, detail="Unknown topology baseline")
    return snapshot


@router.post("/topology/baselines/restore")
def restore_topology_baselines(payload: dict):
    rows = payload.get("baselines")
    if not isinstance(rows, list):
        raise HTTPException(status_code=422, detail="Expected {'baselines': [...]} from a deleted baseline.")
    return {"restored": db.restore_topology_baselines([b for b in rows if isinstance(b, dict)])}


class NeighborImportPayload(BaseModel):
    protocol: str
    ids: list[int] | None = None


@router.post("/topology/neighbors")
def import_topology_neighbors(payload: NeighborImportPayload):
    """Place discovered CDP/LLDP neighbors on the map, linked to the device that saw them.

    With `ids` omitted every stored row of that protocol is imported, grouped by
    the device that reported it, so one click can map several queried devices.
    """
    if payload.protocol not in ("cdp", "lldp"):
        raise HTTPException(status_code=422, detail="protocol must be 'cdp' or 'lldp'.")
    rows = db.list_cdp_neighbors() if payload.protocol == "cdp" else db.list_lldp_neighbors()
    if payload.ids is not None:
        wanted = set(payload.ids)
        rows = [r for r in rows if r["id"] in wanted]
        if not rows:
            raise HTTPException(status_code=404,
                                detail="Those neighbors are no longer in the discovery table — refresh and try again.")
    groups: dict[str, list[dict]] = {}
    for r in rows:
        groups.setdefault(r["device"], []).append(r)
    with _topology_lock:
        result = topology.import_neighbors(groups, payload.protocol)
        result["graph"] = _topology_result(result["graph"])
    return result
