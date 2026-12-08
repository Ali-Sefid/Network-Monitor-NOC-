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
import re
import time
import uuid

from . import database as db

NODE_TYPES = ("router", "switch", "firewall", "server", "cloud", "ap", "host", "service", "generic")
LINK_KINDS = ("ethernet", "fiber", "wireless", "logical")
INVENTORY_FIELDS = {"site": 120, "vlan": 80, "role": 120, "owner": 120,
                    "serial_number": 120, "notes": 2000}

# Map a monitored target type to a device shape on the map.
_TARGET_DEVICE = {"ping": "generic", "http": "cloud", "host": "server", "snmp": "switch",
                  "service": "service", "vmware": "server"}

# CDP and LLDP both report a capability list; the first match wins, so a device
# that is both a Bridge and a Router is drawn as a router.
_CAP_TYPE = (
    (("router",), "router"),
    (("wlan ap", "access point"), "ap"),
    (("switch", "bridge", "sr bridge", "mac relay", "repeater", "tpmr"), "switch"),
    (("telephone", "phone"), "host"),
)
_AP_HINT = re.compile(r"aironet|aruba|access point|wireless|\bwap\b", re.I)
_ROUTER_HINT = re.compile(r"\bisr|\basr|router|edgeos|\bmx\d", re.I)
# Longest first: TenGigabitEthernet must not be shortened by the GigabitEthernet rule.
_PORT_ABBR = (
    ("TwentyFiveGigE", "Twe"), ("FortyGigabitEthernet", "Fo"), ("HundredGigE", "Hu"),
    ("TenGigabitEthernet", "Te"), ("GigabitEthernet", "Gi"), ("FastEthernet", "Fa"),
    ("Port-channel", "Po"), ("Ethernet", "Eth"), ("Vlan", "Vl"),
)


class TopologyConflict(Exception):
    """The stored map changed after the caller loaded it."""


def _empty() -> dict:
    return {"nodes": [], "links": []}


def _nid() -> str:
    return uuid.uuid4().hex[:10]


def _normalize_inventory(raw: object) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    return {
        field: value.strip()[:limit]
        for field, limit in INVENTORY_FIELDS.items()
        if isinstance(value := raw.get(field), str) and value.strip()
    }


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
        inventory = _normalize_inventory(n.get("inventory"))
        nodes.append({
            "id": nid,
            "label": str(n.get("label") or nid),
            "type": ntype if ntype in NODE_TYPES else "generic",
            "target": (str(n["target"]) if n.get("target") else None),
            "address": str(n.get("address") or ""),
            "x": float(n.get("x") or 0.0),
            "y": float(n.get("y") or 0.0),
            "meta": n.get("meta") if isinstance(n.get("meta"), dict) else {},
            **({"inventory": inventory} if inventory else {}),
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
    latest = {s["target"]: s for s in db.latest_monitored_samples()}
    paused = {t["name"] for t in db.list_targets() if t["paused"]}
    for n in graph["nodes"]:
        tn = n.get("target")
        if tn in paused:
            n["status"] = "paused"
            n["latency_ms"] = None
        elif tn in latest:
            s = latest[tn]
            n["status"] = "up" if s["up"] else "down"
            n["latency_ms"] = s["latency_ms"]
        else:
            n["status"] = "unknown"
            n["latency_ms"] = None
    return graph


def save_graph(graph: dict, *, expected_revision: int | None = None) -> dict:
    if not isinstance(graph, dict):
        raise ValueError("Topology must be an object with 'nodes' and 'links'.")
    if not db.set_topology_graph(_normalize(graph), expected_revision=expected_revision):
        raise TopologyConflict("The topology changed elsewhere. Reload the map before saving.")
    return get_graph()


def clear_graph() -> dict:
    db.set_topology_graph(_empty())
    return get_graph()


def save_baseline(name: str) -> dict:
    name = name.strip()
    if not name or len(name) > 100:
        raise ValueError("Name the baseline using 1–100 characters.")
    graph = _normalize(db.get_topology_graph() or _empty())
    if not graph["nodes"]:
        raise ValueError("Add and save a device before saving a baseline.")
    return db.insert_topology_baseline(name, graph)


def _documented_graph(graph: dict) -> dict:
    """Compare documentation fields and ignore canvas positions and live health."""
    labels = {node["id"]: node["label"] for node in graph["nodes"]}
    return {
        "nodes": [{k: v for k, v in node.items() if k not in {"x", "y"}} for node in graph["nodes"]],
        "links": [
            {
                **link,
                "source_label": labels[link["source"]],
                "target_label": labels[link["target"]],
            }
            for link in graph["links"]
        ],
    }


def _site_graph(graph: dict, site: str | None) -> dict:
    if site is None:
        return graph
    nodes = [node for node in graph["nodes"] if node.get("inventory", {}).get("site") == site]
    ids = {node["id"] for node in nodes}
    links = [link for link in graph["links"] if link["source"] in ids and link["target"] in ids]
    return {"nodes": nodes, "links": links}


def compare_baseline(baseline_id: int, site: str | None = None) -> dict | None:
    baseline = db.get_topology_baseline(baseline_id)
    if baseline is None:
        return None
    previous = _documented_graph(_site_graph(_normalize(baseline.pop("graph")), site))
    current = _documented_graph(_site_graph(_normalize(db.get_topology_graph() or _empty()), site))
    changes = []
    for collection, kind in (("nodes", "device"), ("links", "link")):
        before = {row["id"]: row for row in previous[collection]}
        after = {row["id"]: row for row in current[collection]}
        for key in dict.fromkeys([*before, *after]):
            old, new = before.get(key), after.get(key)
            if old is None:
                changes.append({"kind": kind, "action": "added", "before": None, "after": new, "fields": []})
            elif new is None:
                changes.append({"kind": kind, "action": "removed", "before": old, "after": None, "fields": []})
            else:
                fields = [field for field in dict.fromkeys([*old, *new])
                          if field not in {"source_label", "target_label"} and old.get(field) != new.get(field)]
                if fields:
                    changes.append({"kind": kind, "action": "changed", "before": old, "after": new, "fields": fields})
    return {"baseline": baseline, "compared_at": time.time(), "changes": changes}


def auto_graph(include_discovered: bool = False) -> dict:
    """Build a starter topology from monitored targets (and optionally discovered hosts).

    Nodes the operator placed by hand, and the links between them, are carried into the
    rebuilt map instead of being replaced by it.
    """
    targets = db.list_targets()
    previous = _normalize(db.get_topology_graph() or _empty())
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

    # Keep inventory on rebuilt devices. Keep unmatched inventoried devices as
    # standalone nodes so refreshing discovery cannot discard handover records.
    for old in previous["nodes"]:
        if not old.get("inventory"):
            continue
        match = next((node for node in nodes if not node.get("inventory") and (
            node["id"] == old["id"]
            or (old["target"] and node["target"] == old["target"])
            or (old["address"] and old["meta"].get("discovered") and node["meta"].get("discovered")
                and node["address"] == old["address"])
        )), None)
        if match is not None:
            match["inventory"] = old["inventory"]
        else:
            nodes.append(old)

    # A hand-drawn node is documentation someone placed on purpose, so a rebuild has to
    # leave it and its links where they were. "cloud"/"core" and the target/discovery
    # nodes are rebuilt above: carrying those over would double them up.
    built = {n["id"] for n in nodes}
    for old in previous["nodes"]:
        if old["id"] in built or old["target"] or old["meta"].get("discovered"):
            continue
        nodes.append(old)
    placed = {(l["source"], l["target"]) for l in links}
    ids = {n["id"] for n in nodes}
    for old in previous["links"]:
        if (old["source"], old["target"]) in placed:
            continue
        if old["source"] not in ids or old["target"] not in ids:
            continue
        links.append(old)
    db.set_topology_graph(_normalize({"nodes": nodes, "links": links}))
    return get_graph()


# --- Importing CDP / LLDP neighbors onto the map ---

RING_RADIUS = 220.0
NODE_CLEARANCE = 120.0


def _device_type(capabilities, hint: str = "") -> str:
    """Infer a map shape from a neighbor's advertised capabilities."""
    caps = {str(c).strip().lower() for c in (capabilities or [])}
    for names, ntype in _CAP_TYPE:
        if caps.intersection(names):
            return ntype
    # CDP advertises an access point as a plain "Host"; the platform is the clue.
    if _AP_HINT.search(hint):
        return "ap"
    if caps.intersection(("host", "station")):
        return "host"
    if _ROUTER_HINT.search(hint):
        return "router"
    return "generic"


def _match_node(nodes: list[dict], address: str, label: str) -> dict | None:
    """Find an existing node for a device: management address first, then name."""
    addr = (address or "").strip().lower()
    name = (label or "").strip().lower()
    if addr:
        for n in nodes:
            if (n.get("address") or "").strip().lower() == addr:
                return n
    if name:
        for n in nodes:
            if n["label"].strip().lower() == name:
                return n
    return None


def _ring_slots(cx: float, cy: float, taken: list[tuple], count: int) -> list[tuple]:
    """Positions around a hub that keep clear of everything already on the map."""
    out: list[tuple] = []
    radius, slots = RING_RADIUS, 12
    for attempt in range(24):
        for i in range(slots):
            angle = (2 * math.pi * i / slots) - math.pi / 2
            x = round(cx + math.cos(angle) * radius, 1)
            y = round(cy + math.sin(angle) * radius, 1)
            if attempt == 23 or all(math.hypot(x - tx, y - ty) >= NODE_CLEARANCE for tx, ty in taken):
                out.append((x, y))
                taken.append((x, y))
                if len(out) == count:
                    return out
        radius += RING_RADIUS * 0.8
        slots = min(slots + 6, 36)
    return out


def _merge_meta(node: dict, row: dict, protocol: str, device: str) -> None:
    """Record how we learned about this device without touching the operator's edits."""
    meta = node.setdefault("meta", {})
    meta[protocol] = True
    reported = meta.get("reported_by")
    reported = list(reported) if isinstance(reported, list) else []
    if device not in reported:
        reported.append(device)
    meta["reported_by"] = sorted(reported)
    caps = meta.get("capabilities")
    caps = list(caps) if isinstance(caps, list) else []
    meta["capabilities"] = sorted(set(caps) | {str(c) for c in (row.get("capabilities") or [])})
    for key in ("platform", "version", "chassis_id", "sys_desc"):
        val = str(row.get(key) or "").strip()
        if val and not meta.get(key):
            meta[key] = val


def _short_port(port: str) -> str:
    """GigabitEthernet0/1 -> Gi0/1, so a port pair fits on a link label."""
    for long, short in _PORT_ABBR:
        if port.lower().startswith(long.lower()):
            return short + port[len(long):]
    return port


def _port_label(row: dict) -> str:
    local = _short_port(str(row.get("local_port") or "").strip())
    remote = _short_port(str(row.get("neighbor_port") or "").strip())
    if local and remote:
        return f"{local} ↔ {remote}"
    return local or remote


def _connect(links: list[dict], a: dict, b: dict, label: str) -> bool:
    pair = {a["id"], b["id"]}
    for l in links:
        if {l["source"], l["target"]} == pair:
            if not l.get("label") and label:
                l["label"] = label
            return False
    links.append({"id": "l_" + _nid(), "source": a["id"], "target": b["id"],
                  "label": label, "kind": "ethernet", "speed": ""})
    return True


def import_neighbors(groups: dict[str, list[dict]], protocol: str) -> dict:
    """Add CDP/LLDP neighbors to the saved map, one hub per queried device.

    `groups` maps a queried device IP to the neighbor rows it reported. Devices
    already on the map are matched by address then name and are never moved or
    renamed; new ones are placed on a ring around the device that reported them.
    """
    if protocol not in ("cdp", "lldp"):
        raise ValueError("protocol must be 'cdp' or 'lldp'.")
    graph = _normalize(db.get_topology_graph() or _empty())
    nodes, links = graph["nodes"], graph["links"]
    targets = {t["address"]: t for t in db.list_targets()}
    stats = {"nodes_added": 0, "links_added": 0, "already_present": 0, "devices": 0}

    for device, rows in groups.items():
        device = str(device or "").strip()
        rows = [r for r in rows if str(r.get("neighbor_device") or r.get("neighbor_ip") or "").strip()]
        if not device or not rows:
            continue
        stats["devices"] += 1

        bound = targets.get(device)
        hub_label = bound["name"] if bound else device
        hub = _match_node(nodes, device, hub_label)
        if hub is None:
            ys = [n["y"] for n in nodes]
            xs = [n["x"] for n in nodes]
            hub = {
                "id": "n_" + _nid(), "label": hub_label,
                "type": _TARGET_DEVICE.get(bound["type"], "generic") if bound else "switch",
                "target": bound["name"] if bound else None, "address": device,
                "x": round(sum(xs) / len(xs), 1) if xs else 0.0,
                "y": round(max(ys) + 240.0, 1) if ys else 0.0, "meta": {},
            }
            nodes.append(hub)
            stats["nodes_added"] += 1
        elif not hub.get("target") and bound:
            hub["target"] = bound["name"]
        hub.setdefault("meta", {})[f"{protocol}_queried"] = True

        taken = [(n["x"], n["y"]) for n in nodes]
        fresh: list[dict] = []
        for r in rows:
            ip = str(r.get("neighbor_ip") or "").strip()
            name = str(r.get("neighbor_device") or "").strip() or ip
            node = _match_node(nodes, ip, name)
            hint = " ".join(str(r.get(k) or "") for k in ("platform", "sys_desc"))
            inferred = _device_type(r.get("capabilities"), hint)
            if node is None:
                node = {"id": "n_" + _nid(), "label": name, "type": inferred, "target": None,
                        "address": ip, "x": 0.0, "y": 0.0, "meta": {}}
                nodes.append(node)
                fresh.append(node)
                stats["nodes_added"] += 1
            else:
                stats["already_present"] += 1
                if node["type"] == "generic" and inferred != "generic" and not node.get("target"):
                    node["type"] = inferred
            _merge_meta(node, r, protocol, device)
            peer = targets.get(ip)
            if peer and not node.get("target"):
                node["target"] = peer["name"]
            # A device can report itself (its own management IP on a peer port).
            if node["id"] != hub["id"] and _connect(links, hub, node, _port_label(r)):
                stats["links_added"] += 1

        for node, (x, y) in zip(fresh, _ring_slots(hub["x"], hub["y"], taken, len(fresh))):
            node["x"], node["y"] = x, y

    db.set_topology_graph(_normalize(graph))
    return {**stats, "graph": get_graph()}
