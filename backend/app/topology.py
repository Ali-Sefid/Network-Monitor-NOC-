"""Topology map — the devices you monitor and how they connect.

The graph (nodes + links) is stored as one JSON document in the settings table,
so the database stays the source of truth and the whole map is edited live from
the UI (drag to reposition, connect devices, re-layout) without a restart.

A node may be linked to a monitored target by name; when it is, get_graph()
merges that target's latest up/down status and latency so the map shows live
health. Live fields are never persisted — they are recomputed on every read.

auto_graph() builds a sensible starter map from the current targets: an Internet
cloud above a core switch, with every monitored device hanging off the core. The
operator then drags, relabels, and reconnects to match reality.
"""
import math
import uuid

from . import database as db

NODE_TYPES = ("router", "switch", "firewall", "server", "cloud", "ap", "host", "service", "generic")
LINK_KINDS = ("ethernet", "fiber", "wireless", "logical")

# Map a monitored target type to a device shape on the map.
_TARGET_DEVICE = {"ping": "generic", "http": "cloud", "host": "server", "snmp": "switch", "service": "service"}


def _empty() -> dict:
    return {"nodes": [], "links": []}


def _nid() -> str:
    return uuid.uuid4().hex[:10]


def _normalize(graph: dict) -> dict:
    """Coerce a stored/incoming graph into a clean, valid shape.

    Drops malformed entries and links that point at missing nodes, dedupes ids,
    and strips live-only fields (status/latency) so they are never persisted.
    """
    nodes: list[dict] = []
    seen: set[str] = set()
    for n in graph.get("nodes", []):
        if not isinstance(n, dict):
            continue
        nid = str(n.get("id") or _nid())
        if nid in seen:
            continue
        seen.add(nid)
        ntype = n.get("type")
        nodes.append({
            "id": nid,
            "label": str(n.get("label") or nid),
            "type": ntype if ntype in NODE_TYPES else "generic",
            "target": (str(n["target"]) if n.get("target") else None),
            "address": str(n.get("address") or ""),
            "x": float(n.get("x") or 0.0),
            "y": float(n.get("y") or 0.0),
            "meta": n.get("meta") if isinstance(n.get("meta"), dict) else {},
        })
    links: list[dict] = []
    lseen: set[str] = set()
    for l in graph.get("links", []):
        if not isinstance(l, dict):
            continue
        source, target = str(l.get("source") or ""), str(l.get("target") or "")
        if source not in seen or target not in seen or source == target:
            continue
        lid = str(l.get("id") or _nid())
        if lid in lseen:
            continue
        lseen.add(lid)
        kind = l.get("kind")
        links.append({
            "id": lid, "source": source, "target": target,
            "label": str(l.get("label") or ""),
            "kind": kind if kind in LINK_KINDS else "ethernet",
            "speed": str(l.get("speed") or ""),
        })
    return {"nodes": nodes, "links": links}


def get_graph() -> dict:
    graph = _normalize(db.get_topology_graph() or _empty())
    latest = {s["target"]: s for s in db.latest_samples()}
    known = {t["name"] for t in db.list_targets()}
    for n in graph["nodes"]:
        tn = n.get("target")
        if tn and tn in latest:
            s = latest[tn]
            n["status"] = "up" if s["up"] else "down"
            n["latency_ms"] = s["latency_ms"]
        elif tn and tn in known:
            n["status"] = "unknown"
            n["latency_ms"] = None
        else:
            n["status"] = "unknown"
            n["latency_ms"] = None
    return graph


def save_graph(graph: dict) -> dict:
    if not isinstance(graph, dict):
        raise ValueError("Topology must be an object with 'nodes' and 'links'.")
    db.set_topology_graph(_normalize(graph))
    return get_graph()


def clear_graph() -> dict:
    db.set_topology_graph(_empty())
    return get_graph()


def auto_graph(include_discovered: bool = False) -> dict:
    """Build a starter topology from monitored targets (and optionally discovered hosts)."""
    targets = db.list_targets()
    nodes: list[dict] = [
        {"id": "cloud", "label": "Internet", "type": "cloud", "target": None, "address": "", "x": 0.0, "y": -260.0, "meta": {}},
        {"id": "core", "label": "Core switch", "type": "switch", "target": None, "address": "", "x": 0.0, "y": 0.0, "meta": {}},
    ]
    links: list[dict] = [
        {"id": _nid(), "source": "cloud", "target": "core", "label": "WAN", "kind": "fiber", "speed": "1G"},
    ]
    count = len(targets)
    # Offset by half a step so no target lands at the top where the Internet cloud sits.
    offset = math.pi / max(count, 1)
    for i, t in enumerate(targets):
        angle = (2 * math.pi * i / max(count, 1)) - math.pi / 2 + offset
        radius = 280.0
        nid = "t_" + _nid()
        nodes.append({
            "id": nid, "label": t["name"], "type": _TARGET_DEVICE.get(t["type"], "generic"),
            "target": t["name"], "address": t["address"],
            "x": round(math.cos(angle) * radius, 1), "y": round(math.sin(angle) * radius, 1), "meta": {},
        })
        links.append({"id": _nid(), "source": "core", "target": nid, "label": "", "kind": "ethernet", "speed": "1G"})

    if include_discovered:
        existing = {n["address"] for n in nodes if n.get("address")}
        extra = [h for h in db.list_discovered_hosts() if h["ip"] not in existing]
        for j, h in enumerate(extra):
            angle = (2 * math.pi * j / max(len(extra), 1)) - math.pi / 2
            radius = 480.0
            nid = "d_" + _nid()
            nodes.append({
                "id": nid, "label": h.get("hostname") or h["ip"], "type": "generic", "target": None,
                "address": h["ip"], "x": round(math.cos(angle) * radius, 1),
                "y": round(math.sin(angle) * radius, 1), "meta": {"discovered": True},
            })
            links.append({"id": _nid(), "source": "core", "target": nid, "label": "", "kind": "ethernet", "speed": ""})

    db.set_topology_graph(_normalize({"nodes": nodes, "links": links}))
    return get_graph()