"""Background collection loop.

Runs as an asyncio task for the lifetime of the app. Blocking collectors
(ping subprocess, psutil) and all SQLite work are pushed to worker threads via
asyncio.to_thread so they never block the event loop / API requests.
"""
import asyncio
import logging

from . import monitor_rules
from . import alerts
from . import database as db
from . import runtime
from . import vmware
from .collector import collect_target
from .config import settings

log = logging.getLogger("scheduler")

# Bounded so a large inventory can't spawn unbounded subprocesses/threads, but
# concurrent so one slow target can't stretch a cycle past the sample interval.
MAX_CONCURRENT_CHECKS = 16


def _still_current(original: dict, current: dict | None) -> bool:
    # Standalone collector callers can supply a target without a database record.
    return "monitoring_revision" not in original or (current == original and not original["paused"])

_MAINTENANCE_STEPS = (
    "rollup_completed_hours",
    "prune_samples",
    "prune_rollups",
    "prune_notification_log",
)


def _failed_sample(name: str) -> dict:
    return {"target": name, "up": False, "latency_ms": None,
            "status_code": None, "cpu": None, "mem": None, "extra": None}


async def run_once(targets: list[dict]) -> int:
    """Collect and persist one cycle, then return its configured polling interval."""
    sem = asyncio.Semaphore(MAX_CONCURRENT_CHECKS)

    def check_current(target: dict) -> dict | None:
        if "monitoring_revision" in target:
            current = db.get_target(target["name"])
            if not _still_current(target, current):
                return None
        return collect_target(target)

    async def check(target: dict) -> dict | None:
        async with sem:
            try:
                return await asyncio.to_thread(check_current, target)
            except Exception:
                log.exception("Collection failed for %s", target["name"])
                # Record the failure as a down sample: skipping it would hide the
                # outage from alerting and inflate the uptime/SLA report.
                return _failed_sample(target["name"])

    # The shared inventory reads every guest. Use individual reads when a VMware
    # target is paused so its object is excluded from the scheduled requests.
    use_batch = not any(t.get("type") == "vmware" and t.get("paused") for t in targets)
    enabled = [t for t in targets if not t.get("paused")]
    vms = [t for t in enabled if use_batch and t.get("type") == "vmware" and t.get("kind") == "vm"]
    vm_names = {t["name"] for t in vms}
    vm_poll = asyncio.to_thread(vmware.poll_vms, vms) if vms else asyncio.sleep(0, result=[])
    regular, vm_samples = await asyncio.gather(
        asyncio.gather(*(check(t) for t in enabled if t["name"] not in vm_names)),
        vm_poll,
    )
    expected = {t["name"]: t for t in enabled}
    interval = await asyncio.to_thread(_persist_current, [row for row in regular if row], vm_samples, expected)
    await asyncio.to_thread(_maintain)
    return interval


def _persist_current(samples: list[dict], vm_samples: list[dict], expected: dict[str, dict]) -> int:
    with vmware.target_changes, db.monitoring_changes:
        targets = {t["name"]: t for t in db.list_targets()}
        current = []
        for row in samples + vm_samples:
            name = row["target"]
            original = expected[name]
            target = targets.get(name)
            if not _still_current(original, target):
                continue
            current.append(row)
        parents = {}
        hosts = {(t["address"], t.get("moid")): t["name"] for t in expected.values()
                 if t.get("type") == "vmware" and t.get("kind") == "host"}
        if hosts:
            inventory = vmware.stored_inventory() or {}
            conn = vmware.get_connection() or {}
            if conn.get("host") and inventory.get("source") == vmware.endpoint_key(conn):
                guests = {v["moid"]: v.get("host_moid") for v in inventory.get("vms", [])}
                for t in expected.values():
                    if t.get("kind") == "vm" and t["address"] == conn["host"]:
                        parent = hosts.get((t["address"], guests.get(t.get("moid"))))
                        if parent:
                            parents[t["name"]] = parent
        return _persist(current, parents)


def _persist(samples: list[dict], parents: dict[str, str] | None = None) -> int:
    knobs = runtime.get_runtime()
    active = {(a["target"], a["kind"]) for a in db.active_alerts()}
    alerts.prune({s["target"] for s in samples})
    policies, watches = monitor_rules.rules_for_cycle()
    parents = parents or {}
    down_now = {s["target"] for s in samples if not s["up"]}
    for sample in sorted(samples, key=lambda s: s["target"] in parents):
        try:
            db.insert_sample(**sample)
            parent = parents.get(sample["target"])
            name = sample["target"]
            policy = policies.get(name)
            effective = {**knobs, "down_after_samples": policy["failures"], "latency_threshold_ms": policy["latency"]} if policy else knobs
            alerts.evaluate(sample, active=active, knobs=effective,
                            parent_down=parent in down_now and (parent, "down") in active,
                            affected=[child for child, host in parents.items()
                                      if host == sample["target"] and child in down_now])
            if name in watches:
                monitor_rules.evaluate_ports(name, watches[name], policy or monitor_rules.DEFAULT_PORT, knobs["interval_seconds"], active)
        except Exception:
            log.exception("Could not persist/alert sample for %s", sample["target"])

    return knobs["interval_seconds"]


def _maintain() -> None:
    for name in _MAINTENANCE_STEPS:
        try:
            getattr(db, name)()
        except Exception:
            log.exception("Maintenance step %s failed", name)


async def collection_loop(stop: asyncio.Event) -> None:
    """Re-read targets and interval from the DB every cycle so in-app edits apply live."""
    log.info("Collector started (targets and interval are read live from the database)")
    while not stop.is_set():
        interval = settings.interval_seconds
        try:
            targets = await asyncio.to_thread(db.list_targets)
            if not any(t["type"] == "vmware" and t.get("paused") for t in targets):
                await vmware.refresh_if_due()
            interval = await run_once(targets)
        except Exception:
            # A transient failure (e.g. a SQLite lock during a discovery sweep)
            # must never terminate monitoring for the lifetime of the process.
            log.exception("Collection cycle failed; continuing")
        try:
            await asyncio.wait_for(stop.wait(), timeout=max(1, int(interval)))
        except asyncio.TimeoutError:
            pass
    log.info("Collector stopped")
