"""Target definitions: validation + optional first-run seed from a TOML file.

The database is the source of truth at runtime (edited via the API/UI). The TOML
file is only used to seed an empty database on first launch.
"""
import tomllib
from pathlib import Path

from .config import settings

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
        if raw.get("port"):
            cleaned["port"] = int(raw["port"])
    if kind == "service":
        port = int(raw.get("port", 443))
        if not 1 <= port <= 65535:
            raise ValueError("Service port must be between 1 and 65535.")
        cleaned["port"] = port
    return cleaned


def load_targets() -> list[dict]:
    """First-run seed targets from TOML (falls back to sensible defaults)."""
    path = Path(settings.targets_file)
    if not path.exists():
        return [validate_target(t) for t in DEFAULT_TARGETS]
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    return [validate_target(t) for t in data.get("targets", DEFAULT_TARGETS)]