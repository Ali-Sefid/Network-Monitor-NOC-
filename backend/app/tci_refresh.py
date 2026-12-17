"""Persist daily refresh status and keep last-good readings on failure."""
import asyncio
import json
import logging
import time
from datetime import datetime
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from . import database as db, notifications, tci_browser

log = logging.getLogger(__name__)
DAY = 86400


def get_entry(entry_id):
    with db.get_conn() as conn:
        row = conn.execute("SELECT data FROM isp_subscriptions WHERE id=?", (entry_id,)).fetchone()
        return json.loads(row[0]) if row else None


def enabled(entry):
    return bool(entry and entry.get("provider") == "TCI" and entry.get("auto_refresh")
                and not entry.get("archived") and entry.get("category", "internet") == "internet")


def record(entry_id, status, *, expected=None, preview=None):
    changes = {"refresh_status": status, "last_refresh_attempt": time.time()}
    if preview is not None:
        import jdatetime

        persian = jdatetime.date(*map(int, preview["persian_end_date"].split("/")))
        try:
            now = datetime.now(ZoneInfo("Asia/Tehran"))
        except ZoneInfoNotFoundError:
            now = datetime.now().astimezone()
        changes.update(remaining_gb=preview["remaining_gb"], expires_on=persian.togregorian().isoformat(),
                       checked_on=now.date().isoformat())
    with db.get_conn() as conn:
        if expected is not None:
            predicate, args = " AND data=?", (expected,)
        else:
            predicate, args = "", ()
        return bool(conn.execute(
            "UPDATE isp_subscriptions SET data=json_patch(data,?) WHERE id=? "
            "AND json_extract(data,'$.auto_refresh')=1 AND json_extract(data,'$.provider')='TCI' "
            "AND NOT COALESCE(json_extract(data,'$.archived'),0)" + predicate,
            (json.dumps(changes), entry_id, *args),
        ).rowcount)


async def refresh_due():
    with db.get_conn() as conn:
        rows = conn.execute("SELECT id,data FROM isp_subscriptions WHERE json_extract(data,'$.auto_refresh')=1").fetchall()
    for row in rows:
        entry = json.loads(row["data"])
        status = entry.get("refresh_status")
        if (not enabled(entry) or status in (None, "sign_in") or
                time.time() - (entry.get("last_refresh_attempt") or 0) < DAY):
            continue
        try:
            preview = await tci_browser.daily_preview(row["id"])
            if preview is not None:
                record(row["id"], "current", expected=row["data"], preview=preview)
        except tci_browser.SignInRequired:
            if record(row["id"], "sign_in", expected=row["data"]):
                notifications.notify(f"{entry['name']}: TCI sign-in expired. Reconnect in Calendar.", "info")
        except Exception:
            record(row["id"], "failed", expected=row["data"])


async def refresh_loop():
    while True:
        try:
            await refresh_due()
        except Exception:
            log.error("TCI refresh cycle failed.")
        await asyncio.sleep(60)
