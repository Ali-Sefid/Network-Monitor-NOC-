"""Target definitions: validation + optional first-run seed from a TOML file.

The database is the source of truth at runtime (edited via the API/UI). The TOML
file is only used to seed an empty database on first launch.
"""
import logging
import re
import tomllib
from pathlib import Path

from .config import settings
from .ilo import ALLOWED_TRANSPORTS, clean_pin, clean_timeout, normalize_host
from .snmp import AUTH_PROTOCOLS, PRIV_PROTOCOLS, SNMP_PROTOCOLS, normalize_oid

log = logging.getLogger("targets")

ALLOWED_TYPES = ("ping", "http", "host", "snmp", "service", "vmware", "ilo")
ALLOWED_SNMP_TRANSPORTS = ("mock", "pysnmp")
ALLOWED_VMWARE_KINDS = ("vm", "host")

# vSphere managed-object ids come in two shapes. A vCenter prefixes them — vm-1234, host-9,
# datastore-1 — while a standalone ESXi host numbers its virtual machines outright (10, 11)
# and calls itself ha-host. Both are accepted; anything with a separator this code would have
# to quote or escape on the way into the SDK is not.
_MOID_RE = re.compile(r"^(?:[A-Za-z][A-Za-z0-9]*(?:-[\w.:@+]+)+|\d{1,16})$")

DEFAULT_TARGETS = [
    {"name": "Cloudflare DNS", "type": "ping", "address": "1.1.1.1"},
    {"name": "Google DNS", "type": "ping", "address": "8.8.8.8"},
    {"name": "Example HTTPS", "type": "http", "address": "https://example.com"},
    {"name": "This machine", "type": "host", "address": "localhost"},
    {"name": "Cloudflare DoT", "type": "service", "address": "1.1.1.1", "port": 853},
]


def _clean_snmp_credentials(raw: dict, cleaned: dict) -> None:
    """Protocol + read-only credentials, shared by snmp targets and iLO-over-SNMP."""
    protocol = raw.get("protocol") or "v2c"
    if protocol not in SNMP_PROTOCOLS:
        raise ValueError(f"SNMP protocol must be one of: {', '.join(SNMP_PROTOCOLS)}.")
    cleaned["protocol"] = protocol

    if protocol == "v3":
        user = str(raw.get("v3_user") or "").strip()
        if not user:
            raise ValueError("SNMPv3 needs a security username (v3_user).")
        cleaned["v3_user"] = user
        auth = raw.get("v3_auth_protocol") or "none"
        priv = raw.get("v3_priv_protocol") or "none"
        if auth not in AUTH_PROTOCOLS:
            raise ValueError(f"SNMPv3 auth protocol must be one of: {', '.join(AUTH_PROTOCOLS)}.")
        if priv not in PRIV_PROTOCOLS:
            raise ValueError(f"SNMPv3 privacy protocol must be one of: {', '.join(PRIV_PROTOCOLS)}.")
        if priv != "none" and auth == "none":
            raise ValueError("SNMPv3 privacy requires authentication — pick an auth protocol first.")
        cleaned["v3_auth_protocol"] = auth
        cleaned["v3_priv_protocol"] = priv
        for field, label, needed in (
            ("v3_auth_key", "authentication", auth != "none"),
            ("v3_priv_key", "privacy", priv != "none"),
        ):
            value = str(raw.get(field) or "")
            if needed:
                if len(value) < 8:
                    raise ValueError(f"SNMPv3 {label} key must be at least 8 characters.")
                cleaned[field] = value
    elif raw.get("community"):
        cleaned["community"] = str(raw["community"])


def validate_target(raw: dict) -> dict:
    """Normalize + validate a target payload (from API or TOML). Raises ValueError."""
    if raw.get("name") is None:
        raise ValueError("Target 'name' is required.")
    if "address" in raw and raw.get("address") is None:
        raise ValueError("Target 'address' cannot be null.")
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

        _clean_snmp_credentials(raw, cleaned)

        port_raw = raw.get("port")
        if port_raw not in (None, ""):
            port = int(port_raw)
            if not 1 <= port <= 65535:
                raise ValueError("SNMP port must be between 1 and 65535.")
            cleaned["port"] = port

        # Custom monitoring OIDs are stored even while the toggle is off, so
        # turning it off and on again does not lose the operator's work.
        cleaned["custom_oids"] = bool(raw.get("custom_oids", False))
        for field, label in (("cpu_oid", "CPU"), ("mem_oid", "memory")):
            value = str(raw.get(field) or "").strip()
            if value:
                try:
                    value = normalize_oid(value)
                except ValueError as exc:
                    raise ValueError(f"{label} monitoring OID — {exc}") from exc
            cleaned[field] = value
    if kind == "service":
        port = int(raw.get("port", 443))
        if not 1 <= port <= 65535:
            raise ValueError("Service port must be between 1 and 65535.")
        cleaned["port"] = port
    if kind == "ilo":
        transport = raw.get("transport") or "redfish"
        if transport not in ALLOWED_TRANSPORTS:
            raise ValueError(f"iLO transport must be one of: {', '.join(ALLOWED_TRANSPORTS)}.")
        port_raw = raw.get("port")
        if port_raw in (None, ""):
            port_raw = 161 if transport == "snmp" else None
        host, port = normalize_host(address, port_raw)
        username = str(raw.get("username") or "").strip()
        password = str(raw.get("password") or "")
        if len(username) > 200:
            raise ValueError("iLO username must be at most 200 characters.")
        if len(password) > 1024:
            raise ValueError("iLO password must be at most 1024 characters.")
        if transport == "redfish" and not username:
            raise ValueError("iLO Redfish needs a username with read-only access.")
        if transport == "redfish" and not password:
            raise ValueError("iLO Redfish needs a password.")
        cleaned.update(
            address=host, transport=transport, port=port, username=username,
            password=password, tls_pin=clean_pin(raw.get("tls_pin")),
            timeout=clean_timeout(raw.get("timeout", 5)),
        )
        if transport == "snmp":
            # Read-only SNMP credentials, exactly as a snmp target stores them.
            _clean_snmp_credentials(raw, cleaned)
    if kind == "vmware":
        # A hypervisor object has no address the poller can reach on its own: `address`
        # is the ESXi/vCenter endpoint that owns it, and the object is read through that
        # endpoint's session by its vSphere managed-object id.
        subtype = raw.get("kind")
        if subtype not in ALLOWED_VMWARE_KINDS:
            raise ValueError("Hypervisor target kind must be one of: "
                             + ", ".join(ALLOWED_VMWARE_KINDS) + ".")
        moid = str(raw.get("moid") or "").strip()
        if not _MOID_RE.match(moid):
            raise ValueError("Hypervisor targets need the vSphere managed-object id "
                             "shown in the inventory (for example vm-1234, host-9, "
                             "or 10 on a standalone ESXi host).")
        cleaned["kind"] = subtype
        cleaned["moid"] = moid
        # instance_uuid is copied from the inventory, never typed, and vSphere writes
        # it in several shapes — so it is length-bounded rather than pattern-checked.
        cleaned["instance_uuid"] = str(raw.get("instance_uuid") or "").strip()[:80]
        for field in ("hypervisor", "vm_name"):
            cleaned[field] = str(raw.get(field) or "").strip()[:200]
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