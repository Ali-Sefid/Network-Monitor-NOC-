"""REST API consumed by the Next.js dashboard.

Targets and settings are stored in the database and editable at runtime, so the
monitor can be reconfigured for any company from the UI without a restart.
"""
import asyncio
import json
import math
import threading

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from . import database as db
from . import bandwidth
from . import cdp
from . import discovery
from . import ilo
from . import lldp
from . import nmap_scan
from . import notifications
from . import ranges
from . import runtime
from . import snmp
from . import topology
from . import vmware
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
    _deleted_targets[name] = target
    while len(_deleted_targets) > DELETED_TARGET_KEEP:
        _deleted_targets.pop(next(iter(_deleted_targets)))
    _remember_history(name, db.clear_target_history(name))


def _history_counts(snapshot: dict) -> dict:
    return {"samples": len(snapshot.get("samples") or []),
            "alerts": len(snapshot.get("alerts") or []),
            "rollups": len(snapshot.get("rollups") or [])}


def _redact_target(t: dict) -> dict:
    """Device credentials are write-only — expose only whether one is stored."""
    out = dict(t)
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


@router.post("/targets/{name:path}/snmp/query")
async def snmp_query(name: str, payload: dict):
    """Read-only OID explorer: one GET, or a bounded walk of a subtree.

    The host and credentials come from the stored target, so this can never be
    pointed at an arbitrary address. Only GET/GETNEXT are ever sent.
    """
    target = db.get_target(name)
    if target is None:
        raise HTTPException(status_code=404, detail="Unknown target")
    oid = str(payload.get("oid") or "")
    mode = str(payload.get("mode") or "get")
    try:
        normalized = snmp.normalize_oid(oid)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    try:
        result = await snmp.query_target(target, normalized, mode, payload.get("max_rows") or 200)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except snmp.SNMPError as exc:
        return {"ok": False, "target": name, "address": target["address"],
                "oid": normalized, "mode": mode, "rows": [], "truncated": False, **exc.as_dict()}
    except Exception as exc:
        return {"ok": False, "target": name, "address": target["address"], "oid": normalized,
                "mode": mode, "rows": [], "truncated": False,
                "error": f"{type(exc).__name__}: {exc}", "error_kind": "client",
                "hint": "The SNMP client could not run — check the protocol and credentials."}
    return {"ok": True, **result}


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
    if (body.get("type") or existing.get("type")) == "vmware":
        for field in VMWARE_CONFIG:
            if body.get(field) in (None, "") and existing.get(field) not in (None, ""):
                body[field] = existing[field]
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
    existing = db.get_target(name)
    if existing is None:
        raise HTTPException(status_code=404, detail="Unknown target")
    # Undo must not need the credentials back from the browser (they are never
    # sent there), so the full row — and the record that goes with it — is kept
    # server-side for a short while.
    _remember_target(existing)
    db.delete_target(name)
    return None


@router.post("/targets/{name:path}/restore")
def restore_target(name: str):
    if db.get_target(name) is not None:
        raise HTTPException(status_code=409, detail=f"Target '{name}' already exists.")
    snapshot = _deleted_targets.pop(name, None)
    if snapshot is None:
        raise HTTPException(status_code=404, detail="Nothing to restore for this target — add it again.")
    db.upsert_target(snapshot)
    history = _forget_history(name)
    # The count travels back so the panel can say what it actually did: the buffer is
    # short-lived and in memory, so a restore after a restart brings the device alone.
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
    try:
        rows, refused = vmware.targets_by_moid(payload.moids)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    removed = []
    for row in rows:
        _remember_target(row)      # the same undo the Manage panel offers
        db.delete_target(row["name"])
        removed.append(row["name"])
    return {"removed": removed, "refused": refused, "targets": removed}


@router.delete("/vmware")
def delete_vmware(remove_targets: bool = True):
    """Forget the endpoint. `remove_targets` also drops the hypervisor targets it owns —
    without a login they can only ever read as down."""
    return vmware.disconnect(remove_targets=remove_targets)


@router.post("/vmware/restore")
def restore_vmware():
    """Undo a disconnect from the server-side tombstone. There is no body on purpose:
    the forgotten row holds the vSphere password, which must never cross the wire."""
    return vmware.restore()


# --- Topology / rack map ---

_topology_lock = threading.RLock()


def _topology_result(graph: dict) -> dict:
    return {**graph, "revision": db.get_topology_revision()}


@router.get("/topology")
def get_topology():
    with _topology_lock:
        return _topology_result(topology.get_graph())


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
def compare_topology_baseline(baseline_id: int):
    report = topology.compare_baseline(baseline_id)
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
