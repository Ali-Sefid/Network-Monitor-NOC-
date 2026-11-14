"""Target definitions: validation + optional first-run seed from a TOML file.

The database is the source of truth at runtime (edited via the API/UI). The TOML
file is only used to seed an empty database on first launch.
"""
import logging
import tomllib
from pathlib import Path

from .config import settings

log = logging.getLogger("targets")

ALLOWED_TYPES = ("ping", "http", "host", "snmp", "service")
ALLOWED_SNMP_TRANSPORTS = ("mock", "pysnmp")

DEFAULT_TARGETS = [
    {"name": "Cloudflare DNS", "type": "ping", "address": "1.1.1.1"},
    {"name": "Google DNS", "type": "ping", "address": "8.8.8.8"},
    {"name": "Example HTTPS", "type": "http", "address": "https://example.com"},
    {"name": "This machine", "type": "host", "address": "localhost"},
    {"name": "Cloudflare DoT", "type": "service", "address": "1.1.1.1", "port": 853},
]


def validate_target(raw: dict) -> dict:
    """Normalize + validate a target payload (from API or TOML). Raises ValueError."""
    name = str(raw.get("name", "")).strip()
    kind = raw.get("type")
    address = str(raw.get("address", "")).strip()

    if not name:
        raise ValueError("Target 'name' is required.")
    if kind not in ALLOWED_TYPES:
        raise ValueError(f"Unsupported type '{kind}'. Use one of: {', '.join(ALLOWED_TYPES)}.")
    if not address and kind != "host":
        raise ValueError("Target 'address' is required for this type.")

    cleaned = {"name": name, "type": kind, "address": address or "localhost"}

    if kind == "snmp":
        transport = raw.get("transport", "pysnmp")
        if transport not in ALLOWED_SNMP_TRANSPORTS:
            raise ValueError(f"SNMP transport must be one of: {', '.join(ALLOWED_SNMP_TRANSPORTS)}.")
        cleaned["transport"] = transport
        if raw.get("community"):
            cleaned["community"] = str(raw["community"])
        port_raw = raw.get("port")
        if port_raw not in (None, ""):
            port = int(port_raw)
            if not 1 <= port <= 65535:
                raise ValueError("SNMP port must be between 1 and 65535.")
            cleaned["port"] = port
    if kind == "service":
        port = int(raw.get("port", 443))
        if not 1 <= port <= 65535:
            raise ValueError("Service port must be between 1 and 65535.")
        cleaned["port"] = port
    return cleaned


def load_targets() -> list[dict]:
    """First-run seed targets from TOML (falls back to sensible defaults).

    A bad entry is skipped rather than raised: this runs inside the app's lifespan,
    so an exception here would stop the whole service from booting.
    """
    path = Path(settings.targets_file)
    if not path.exists():
        return [validate_target(t) for t in DEFAULT_TARGETS]
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, OSError) as exc:
        log.error("Could not read %s (%s); seeding default targets", path, exc)
        return [validate_target(t) for t in DEFAULT_TARGETS]
    out = []
    for raw in data.get("targets", DEFAULT_TARGETS):
        try:
            out.append(validate_target(raw))
        except (ValueError, TypeError) as exc:
            log.warning("Skipping invalid target in %s: %s", path.name, exc)
    return out