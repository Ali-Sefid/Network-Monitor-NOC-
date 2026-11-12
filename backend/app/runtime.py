"""Runtime settings: env defaults overridden by values edited in the app (stored in DB).

This lets an operator tune the monitor per-company from the UI without restarting
or editing files. Only a small, safe set of knobs is exposed.
"""
from . import database as db
from .config import settings

EDITABLE_KEYS = ("interval_seconds", "latency_threshold_ms", "down_after_samples", "sla_target_pct")


def get_runtime() -> dict:
    base = {key: getattr(settings, key) for key in EDITABLE_KEYS}
    overrides = db.get_settings_overrides()
    for key in EDITABLE_KEYS:
        if key in overrides:
            base[key] = overrides[key]
    return base