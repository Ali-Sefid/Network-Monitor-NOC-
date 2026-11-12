"""Threshold alert engine.

State machine per target:
  * count consecutive failures; after `down_after_samples` -> open a "down" alert
  * once it recovers -> resolve the "down" alert (and push a recovery notice)
  * latency above threshold -> open a "latency" alert; back under -> resolve

Alerts are persisted to SQLite and handed to `notifications` for delivery to
the operator's chosen channels (Telegram / Slack / ntfy / email / webhook).
Delivery is non-blocking so a slow channel never stalls the collector.
"""
import logging

from . import database as db
from . import notifications
from . import runtime

log = logging.getLogger("alerts")

# In-memory running state (rebuilt on restart; fine for a lab monitor).
_fail_counts: dict[str, int] = {}


def evaluate(sample: dict) -> None:
    target = sample["target"]
    up = sample["up"]
    knobs = runtime.get_runtime()
    down_after = knobs["down_after_samples"]
    latency_threshold = knobs["latency_threshold_ms"]

    # --- reachability ---
    if up:
        _fail_counts[target] = 0
        was_down = _has_active(target, "down")
        db.resolve_alerts(target, "down")
        if was_down:
            msg = f"{target} recovered — back UP"
            notifications.notify(msg, "recovery", target)
    else:
        _fail_counts[target] = _fail_counts.get(target, 0) + 1
        if _fail_counts[target] == down_after:
            msg = f"{target} is DOWN ({_fail_counts[target]} consecutive failed checks)"
            db.open_alert(target, "down", msg)
            notifications.notify(msg, "down", target)

    # --- latency (ping/http only) ---
    latency = sample.get("latency_ms")
    if latency is not None:
        if latency > latency_threshold:
            if not _has_active(target, "latency"):
                msg = f"{target} high latency: {latency:.0f}ms (> {latency_threshold:.0f}ms)"
                db.open_alert(target, "latency", msg)
                notifications.notify(msg, "latency", target)
        else:
            was_slow = _has_active(target, "latency")
            db.resolve_alerts(target, "latency")
            if was_slow:
                msg = f"{target} latency back to normal ({latency:.0f}ms)"
                notifications.notify(msg, "recovery", target)


def _has_active(target: str, kind: str) -> bool:
    return any(a["target"] == target and a["kind"] == kind for a in db.active_alerts())