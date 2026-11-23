"""Threshold alert engine.

State machine per target:
  * count consecutive failures; after `down_after_samples` -> open a "down" alert
  * once it recovers -> resolve the "down" alert (and push a recovery notice)
  * latency above threshold -> open a "latency" alert; back under -> resolve

Alerts are persisted to SQLite and handed to `notifications` for delivery to
the operator's chosen channels (Telegram / Slack / ntfy / email / webhook).
Delivery is non-blocking so a slow channel never stalls the collector.

`evaluate` accepts the cycle's active-alert set and runtime knobs so the caller
can fetch them once instead of re-querying SQLite several times per sample.
"""
import logging
import time

from . import database as db
from . import notifications
from . import runtime

log = logging.getLogger("alerts")

# In-memory running state (rebuilt on restart; fine for a lab monitor).
_fail_counts: dict[str, int] = {}
_latency_opened_at: dict[str, float] = {}

# A target hovering near the threshold would otherwise open/resolve every cycle
# and spam every channel. Resolve only well below the threshold, and damp
# re-opening after a flap.
LATENCY_HYSTERESIS = 0.8
LATENCY_COOLDOWN_SECONDS = 300.0


def prune(names: set[str]) -> None:
    """Forget running state for targets that no longer exist.

    Without this a deleted target's failure count survives in memory, so re-adding
    it under the same name could alert on its very first check.
    """
    for name in list(_fail_counts):
        if name not in names:
            del _fail_counts[name]
    for name in list(_latency_opened_at):
        if name not in names:
            del _latency_opened_at[name]


def evaluate(sample: dict, *, active: set[tuple[str, str]] | None = None,
             knobs: dict | None = None) -> None:
    target = sample["target"]
    up = sample["up"]
    if knobs is None:
        knobs = runtime.get_runtime()
    down_after = knobs["down_after_samples"]
    latency_threshold = knobs["latency_threshold_ms"]
    if active is None:
        active = {(a["target"], a["kind"]) for a in db.active_alerts()}

    # --- reachability ---
    if up:
        _fail_counts[target] = 0
        if (target, "down") in active:
            db.resolve_alerts(target, "down")
            active.discard((target, "down"))
            msg = f"{target} recovered — back UP"
            notifications.notify(msg, "recovery", target)
    else:
        _fail_counts[target] = _fail_counts.get(target, 0) + 1
        # ">=" not "==": lowering the threshold at runtime must still alert a
        # target that is already past the new count.
        if _fail_counts[target] >= down_after and (target, "down") not in active:
            msg = f"{target} is DOWN ({_fail_counts[target]} consecutive failed checks)"
            db.open_alert(target, "down", msg)
            active.add((target, "down"))
            notifications.notify(msg, "down", target)

    # --- latency (ping/http only) ---
    latency = sample.get("latency_ms")
    if latency is None:
        # Nothing below can resolve a latency alert without a number, so a target that
        # stops reporting one — switched to snmp/host/vmware in Manage, or failing outright
        # — would keep "high latency" open forever next to a healthy card. Close it quietly:
        # there is no measured recovery to announce.
        if (target, "latency") in active:
            db.resolve_alerts(target, "latency")
            active.discard((target, "latency"))
        return
    if latency > latency_threshold:
        if (target, "latency") in active:
            return
        if time.time() - _latency_opened_at.get(target, 0.0) < LATENCY_COOLDOWN_SECONDS:
            return
        _latency_opened_at[target] = time.time()
        msg = f"{target} high latency: {latency:.0f}ms (> {latency_threshold:.0f}ms)"
        db.open_alert(target, "latency", msg)
        active.add((target, "latency"))
        notifications.notify(msg, "latency", target)
    elif latency < latency_threshold * LATENCY_HYSTERESIS and (target, "latency") in active:
        db.resolve_alerts(target, "latency")
        active.discard((target, "latency"))
        msg = f"{target} latency back to normal ({latency:.0f}ms)"
        notifications.notify(msg, "recovery", target)