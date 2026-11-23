"""Saved discovery ranges — the operator's own preset list.

The CIDR chips under the discovery input used to be four hard-coded networks.
Operators sweep the same handful of subnets every day (office LAN, cameras,
servers, a lab), so the list is now theirs: named, ordered, editable, and stored
in the database like the topology map — one JSON document in `settings`, shared
by every browser that talks to this monitor.

Saving a range is not scanning it. A public range may be saved (it is just a
bookmark); the authorization opt-in is still enforced when a sweep starts.
"""
import uuid

from . import database as db
from .discovery import parse_network, spec_is_private, spec_label

MAX_RANGES = 24
MAX_LABEL = 40

# First-run seeds: the networks the old hard-coded chips offered.
DEFAULT_RANGES = ("192.168.1.0/24", "192.168.0.0/24", "10.0.0.0/24", "172.16.0.0/24")


def _new_id() -> str:
    return uuid.uuid4().hex[:10]


def normalize(entry: dict) -> dict:
    """Validate one range and return its stored shape.

    The spec is canonicalised (192.168.1.5/24 -> 192.168.1.0/24, and a last-octet
    range 192.168.200.1-10 -> 192.168.200.1-192.168.200.10) so the same network
    cannot be saved twice under different spellings, and ``hosts`` is the number
    of addresses a sweep would actually probe.
    """
    cidr = str(entry.get("cidr") or "").strip()
    hosts = parse_network(cidr)  # raises ValueError: empty, malformed, IPv6, too large
    return {
        "id": str(entry.get("id") or _new_id()),
        "label": str(entry.get("label") or "").strip()[:MAX_LABEL],
        "cidr": spec_label(cidr),
        "hosts": len(hosts),
        "private": spec_is_private(cidr),
    }


def _defaults() -> list[dict]:
    return [normalize({"cidr": c}) for c in DEFAULT_RANGES]


def get_ranges() -> list[dict]:
    """The saved list, seeding the defaults on first read so ids stay stable."""
    stored = db.get_saved_ranges()
    if stored is None:
        seeded = _defaults()
        if db.seed_saved_ranges(seeded):
            return seeded
        # Someone saved the list in the meantime: their ranges win, not the defaults.
        stored = db.get_saved_ranges() or []
    out: list[dict] = []
    seen: set[str] = set()
    ids: set[str] = set()
    for entry in stored:
        if not isinstance(entry, dict):
            continue
        try:
            r = normalize(entry)
        except ValueError:
            continue  # a hand-edited or stale row must not break the whole list
        if r["cidr"] in seen or r["id"] in ids:
            continue
        seen.add(r["cidr"])
        ids.add(r["id"])
        out.append(r)
    return out[:MAX_RANGES]


def get_revision() -> int:
    return db.get_ranges_revision()


class StaleRangesError(Exception):
    """Another operator saved the list since this session last read it."""


def save_ranges(entries: list, base_rev: int | None = None) -> list[dict]:
    """Replace the list, preserving order. Rejects invalid or duplicate ranges."""
    if not isinstance(entries, list):
        raise ValueError("ranges must be a list")
    if len(entries) > MAX_RANGES:
        raise ValueError(f"Too many saved ranges ({len(entries)}); the cap is {MAX_RANGES}.")
    out: list[dict] = []
    seen_cidr: set[str] = set()
    seen_id: set[str] = set()
    for i, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ValueError(f"Range #{i + 1} is not an object")
        try:
            r = normalize(entry)
        except ValueError as exc:
            raise ValueError(f"Range #{i + 1}: {exc}") from exc
        if r["cidr"] in seen_cidr:
            raise ValueError(f"{r['cidr']} is already saved — each range can appear only once.")
        if r["id"] in seen_id:
            r["id"] = _new_id()
        seen_cidr.add(r["cidr"])
        seen_id.add(r["id"])
        out.append(r)
    if not db.replace_saved_ranges(out, base_rev):
        raise StaleRangesError(
            "Another session changed the saved ranges — showing their latest list instead.")
    return out