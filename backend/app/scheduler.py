"""Background collection loop.

Runs as an asyncio task for the lifetime of the app. Blocking collectors
(ping subprocess, psutil) are pushed to a worker thread via asyncio.to_thread
so they never block the event loop / API requests.
"""
import asyncio
import logging

from . import alerts
from . import database as db
from . import runtime
from .collector import collect_target

log = logging.getLogger("scheduler")


async def run_once(targets: list[dict]) -> None:
    for target in targets:
        try:
            sample = await asyncio.to_thread(collect_target, target)
        except Exception:
            log.exception("Collection failed for %s", target["name"])
            continue
        db.insert_sample(**sample)
        alerts.evaluate(sample)
    db.rollup_completed_hours()
    db.prune_samples()
    db.prune_rollups()
    db.prune_notification_log()


async def collection_loop(stop: asyncio.Event) -> None:
    """Re-read targets and interval from the DB every cycle so in-app edits apply live."""
    log.info("Collector started (targets and interval are read live from the database)")
    while not stop.is_set():
        targets = db.list_targets()
        await run_once(targets)
        interval = runtime.get_runtime()["interval_seconds"]
        try:
            await asyncio.wait_for(stop.wait(), timeout=interval)
        except asyncio.TimeoutError:
            pass
    log.info("Collector stopped")