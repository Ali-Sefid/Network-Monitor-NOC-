"""Background collection loop.

Runs as an asyncio task for the lifetime of the app. Blocking collectors
(ping subprocess, psutil) and all SQLite work are pushed to worker threads via
asyncio.to_thread so they never block the event loop / API requests.
"""
import asyncio
import logging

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

    async def check(target: dict) -> dict:
        async with sem:
            try:
                return await asyncio.to_thread(collect_target, target)
            except Exception:
                log.exception("Collection failed for %s", target["name"])
                # Record the failure as a down sample: skipping it would hide the
                # outage from alerting and inflate the uptime/SLA report.
                return _failed_sample(target["name"])

    vms = [t for t in targets if t.get("type") == "vmware" and t.get("kind") == "vm"]
    vm_names = {t["name"] for t in vms}
    vm_poll = asyncio.to_thread(vmware.poll_vms, vms) if vms else asyncio.sleep(0, result=[])
    regular, vm_samples = await asyncio.gather(
        asyncio.gather(*(check(t) for t in targets if t["name"] not in vm_names)),
        vm_poll,
    )
    interval = await asyncio.to_thread(_persist_current, regular, vm_samples)
    await asyncio.to_thread(_maintain)
    return interval


def _persist_current(samples: list[dict], vm_samples: list[dict]) -> int:
    if not vm_samples:
        return _persist(samples)
    with vmware.target_changes:
        targets = {t["name"]: t.get("moid") for t in db.list_targets()
                   if t.get("type") == "vmware" and t.get("kind") == "vm"}
        current = [row for row in vm_samples if row["target"] in targets
                   and targets[row["target"]] == row["extra"].get("moid")]
        return _persist(samples + current)


def _persist(samples: list[dict]) -> int:
    knobs = runtime.get_runtime()
    active = {(a["target"], a["kind"]) for a in db.active_alerts()}
    alerts.prune({s["target"] for s in samples})
    for sample in samples:
        try:
            db.insert_sample(**sample)
            alerts.evaluate(sample, active=active, knobs=knobs)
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
