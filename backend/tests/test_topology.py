"""Tests for the topology graph (DB-backed, no network)."""
import pytest
from fastapi.testclient import TestClient

from app import database as db
from app import topology
from app.config import settings
from app.main import app


@pytest.fixture()
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "topo.db"))
    db.init_db()
    yield


def test_empty_graph(temp_db):
    g = topology.get_graph()
    assert g == {"nodes": [], "links": []}


def test_inventory_persists_and_survives_auto_build(temp_db):
    db.upsert_target({"name": "Router", "type": "ping", "address": "127.0.0.1"})
    router = {"id": "r", "label": "Router", "target": "Router",
              "inventory": {"site": " Main office ", "vlan": "10, 20", "owner": 42, "unknown": "omit"}}
    standalone = {"id": "spare", "label": "Spare switch",
                  "inventory": {"serial_number": "ABC123", "notes": "Rack 2\nShelf 1"}}
    topology.save_graph({"nodes": [router, standalone], "links": []})
    saved = topology.get_graph()["nodes"]
    assert saved[0]["inventory"] == {"site": "Main office", "vlan": "10, 20"}
    assert saved[1]["inventory"] == standalone["inventory"]
    rebuilt = {node["label"]: node for node in topology.auto_graph()["nodes"]}
    assert rebuilt["Router"]["inventory"] == saved[0]["inventory"]
    assert rebuilt["Spare switch"]["inventory"] == saved[1]["inventory"]


def test_auto_graph_keeps_hand_drawn_nodes_and_links(temp_db):
    """Auto-build documents the monitored fleet; it must not erase the operator's map."""
    db.upsert_target({"name": "Router", "type": "ping", "address": "127.0.0.1"})
    branch = {"id": "branch", "label": "Branch office", "type": "cloud", "x": 400.0, "y": 300.0}
    vpn = {"id": "l1", "source": "core", "target": "branch", "label": "VPN", "kind": "logical", "speed": ""}
    topology.save_graph({"nodes": [{"id": "core", "label": "Core switch", "type": "switch"}, branch],
                         "links": [vpn]})
    g = topology.auto_graph()
    assert any(n["id"] == "branch" and n["x"] == 400.0 for n in g["nodes"])
    assert any(l["source"] == "core" and l["target"] == "branch" for l in g["links"])
    again = topology.auto_graph()   # rebuilding twice must not double the hand-placed work
    assert sum(1 for n in again["nodes"] if n["id"] == "branch") == 1
    assert sum(1 for l in again["links"] if l["source"] == "core" and l["target"] == "branch") == 1
    assert sum(1 for n in again["nodes"] if n["id"] == "core") == 1


def test_baseline_reports_removal_of_inventory_fields(temp_db):
    node = {"id": "r", "label": "Router", "inventory": {"site": "Main office"}}
    topology.save_graph({"nodes": [node], "links": []})
    baseline = topology.save_baseline("Before")
    topology.save_graph({"nodes": [{**node, "inventory": {"site": " "}}], "links": []})
    changes = topology.compare_baseline(baseline["id"])["changes"]
    assert len(changes) == 1
    assert changes[0]["fields"] == ["inventory"]
    assert "inventory" not in changes[0]["after"]


def test_baseline_api_compares_saved_documentation(temp_db):
    client = TestClient(app)
    base_url = "/api/topology/baselines"
    assert client.post(base_url, json={"name": "Empty"}).status_code == 422
    router = {"id": "r", "label": "Router", "target": "Router", "type": "router"}
    switch = {"id": "s", "label": "Switch", "type": "switch"}
    old_host = {"id": "old", "label": "Old host"}
    new_host = {"id": "new", "label": "New host"}
    uplink = {"id": "uplink", "source": "r", "target": "s", "label": "Gi1 ↔ Gi2", "speed": "1G"}
    retired = {"id": "retired", "source": "s", "target": "old"}
    topology.save_graph({"nodes": [router, switch, old_host], "links": [uplink, retired]})

    saved = client.post(base_url, json={"name": " Initial install "})
    assert saved.status_code == 201
    baseline = saved.json()
    assert baseline["name"] == "Initial install"
    assert client.get(base_url).json() == [baseline]
    compare_url = f"{base_url}/{baseline['id']}/compare"

    topology.save_graph({"nodes": [{**router, "x": 50, "status": "down"}, switch, old_host],
                         "links": [retired, uplink]})
    assert client.get(compare_url).json()["changes"] == []

    topology.save_graph({
        "nodes": [router, {**switch, "label": "Core"}, new_host],
        "links": [{**uplink, "label": "Gi1 ↔ Gi3"},
                  {"id": "replacement", "source": "s", "target": "new"}],
    })
    report = client.get(compare_url).json()
    assert report["baseline"] == baseline
    changes = {(row["kind"], row["action"]): row for row in report["changes"]}
    assert set(changes) == {(kind, action) for kind in ("device", "link")
                            for action in ("added", "removed", "changed")}
    assert changes["device", "changed"]["fields"] == ["label"]
    link = changes["link", "changed"]
    assert link["fields"] == ["label"]
    assert link["before"]["target_label"] == "Switch"
    assert link["after"]["target_label"] == "Core"
    assert link["after"]["label"] == "Gi1 ↔ Gi3"
    assert client.get(f"{base_url}/999/compare").status_code == 404


def test_auto_graph_builds_from_targets(temp_db):
    db.upsert_target({"name": "r1", "type": "ping", "address": "1.1.1.1"})
    db.upsert_target({"name": "sw", "type": "snmp", "address": "10.0.0.2", "transport": "mock"})
    db.upsert_target({"name": "vm1", "type": "vmware", "address": "10.0.0.5",
                      "kind": "vm", "moid": "vm-101"})
    g = topology.auto_graph()
    ids = {n["id"] for n in g["nodes"]}
    assert "core" in ids and "cloud" in ids
    labeled = {n["label"] for n in g["nodes"]}
    assert {"r1", "sw", "vm1"} <= labeled
    # cloud->core plus core->each target
    assert len(g["links"]) == 4
    sw = next(n for n in g["nodes"] if n["label"] == "sw")
    assert sw["type"] == "switch"
    assert sw["target"] == "sw"
    # a promoted virtual machine is a compute node, not an unknown blob
    assert next(n for n in g["nodes"] if n["label"] == "vm1")["type"] == "server"


def test_auto_graph_merges_live_status(temp_db):
    db.upsert_target({"name": "r1", "type": "ping", "address": "1.1.1.1"})
    topology.auto_graph()
    db.insert_sample("r1", True, latency_ms=7.5)
    g = topology.get_graph()
    node = next(n for n in g["nodes"] if n["target"] == "r1")
    assert node["status"] == "up"
    assert node["latency_ms"] == 7.5


def test_auto_graph_down_status(temp_db):
    db.upsert_target({"name": "r1", "type": "ping", "address": "1.1.1.1"})
    topology.auto_graph()
    db.insert_sample("r1", False)
    node = next(n for n in topology.get_graph()["nodes"] if n["target"] == "r1")
    assert node["status"] == "down"


def test_topology_shows_paused_target_without_stale_latency(temp_db):
    db.upsert_target({"name": "r1", "type": "ping", "address": "127.0.0.1"})
    topology.auto_graph()
    db.insert_sample("r1", True, latency_ms=7.5)
    db.set_monitoring_paused("r1", True)
    node = next(n for n in topology.get_graph()["nodes"] if n["target"] == "r1")
    assert node["status"] == "paused" and node["latency_ms"] is None


def test_save_graph_roundtrip(temp_db):
    graph = {
        "nodes": [{"id": "a", "label": "A", "type": "router", "x": 10, "y": 20},
                  {"id": "b", "label": "B", "type": "server", "x": 30, "y": 40}],
        "links": [{"id": "l1", "source": "a", "target": "b", "kind": "fiber", "speed": "10G"}],
    }
    saved = topology.save_graph(graph)
    assert len(saved["nodes"]) == 2
    assert saved["links"][0]["speed"] == "10G"
    again = topology.get_graph()
    assert {n["id"] for n in again["nodes"]} == {"a", "b"}


def test_save_graph_strips_live_fields(temp_db):
    topology.save_graph({"nodes": [{"id": "a", "label": "A", "type": "router", "x": 0, "y": 0,
                                    "status": "up", "latency_ms": 99}], "links": []})
    stored = db.get_topology_graph()
    assert "status" not in stored["nodes"][0]
    assert "latency_ms" not in stored["nodes"][0]


def test_normalize_drops_dangling_links(temp_db):
    saved = topology.save_graph({
        "nodes": [{"id": "a", "label": "A", "type": "router", "x": 0, "y": 0}],
        "links": [{"id": "l1", "source": "a", "target": "ghost"},
                  {"id": "l2", "source": "a", "target": "a"}],
    })
    assert saved["links"] == []


def test_normalize_dedupes_and_defaults(temp_db):
    saved = topology.save_graph({
        "nodes": [{"id": "a", "label": "A", "type": "nonsense", "x": 1, "y": 2},
                  {"id": "a", "label": "dup", "type": "server", "x": 9, "y": 9}],
        "links": [],
    })
    assert len(saved["nodes"]) == 1
    assert saved["nodes"][0]["type"] == "generic"


def test_save_graph_rejects_non_object(temp_db):
    with pytest.raises(ValueError):
        topology.save_graph(["not", "a", "graph"])


def test_api_rejects_a_stale_topology_save(temp_db):
    client = TestClient(app)
    empty = client.get("/api/topology").json()
    assert empty["revision"] == 0
    first = {"nodes": [{"id": "a", "label": "A"}], "links": [], "revision": empty["revision"]}
    saved = client.put("/api/topology", json=first)
    assert saved.status_code == 200 and saved.json()["revision"] == 1

    stale = {"nodes": [{"id": "b", "label": "B"}], "links": [], "revision": empty["revision"]}
    refused = client.put("/api/topology", json=stale)
    assert refused.status_code == 409
    assert [node["id"] for node in client.get("/api/topology").json()["nodes"]] == ["a"]


def test_api_undo_refuses_to_overwrite_a_newer_map(temp_db):
    client = TestClient(app)
    before = {"nodes": [{"id": "a", "label": "Before"}], "links": []}
    snapshot = client.put("/api/topology", json=before).json()
    built = client.post("/api/topology/auto").json()
    newer = {"nodes": [{"id": "new", "label": "Newer work"}], "links": [],
             "revision": built["revision"]}
    assert client.put("/api/topology", json=newer).status_code == 200

    undo = client.put("/api/topology", json=snapshot)
    assert undo.status_code == 409
    assert [node["id"] for node in client.get("/api/topology").json()["nodes"]] == ["new"]


@pytest.mark.parametrize("method,path", [
    ("post", "/api/topology/auto"),
    ("delete", "/api/topology"),
])
def test_api_destructive_action_undo_uses_result_revision(temp_db, method, path):
    client = TestClient(app)
    before = {"nodes": [{"id": "a", "label": "Before", "inventory": {"site": "Office"}}],
              "links": []}
    snapshot = client.put("/api/topology", json=before).json()
    changed = getattr(client, method)(path)
    assert changed.status_code == 200

    undo = client.put("/api/topology", json={**snapshot, "revision": changed.json()["revision"]})
    assert undo.status_code == 200
    restored = undo.json()
    assert [node["id"] for node in restored["nodes"]] == ["a"]
    assert restored["nodes"][0]["inventory"] == {"site": "Office"}


def test_clear_graph(temp_db):
    topology.auto_graph()
    assert len(topology.get_graph()["nodes"]) == 2  # cloud + core, no targets
    g = topology.clear_graph()
    assert g == {"nodes": [], "links": []}


def test_auto_graph_include_discovered(temp_db):
    db.upsert_target({"name": "r1", "type": "ping", "address": "1.1.1.1"})
    db.upsert_discovered_host("192.168.1.50", "printer.lan", 3.0, 1)
    g = topology.auto_graph(include_discovered=True)
    assert any(n["address"] == "192.168.1.50" for n in g["nodes"])


def test_baseline_api_deletes_and_restores(temp_db):
    client = TestClient(app)
    base_url = "/api/topology/baselines"
    node = {"id": "r", "label": "Router", "target": "Router", "type": "router"}
    topology.save_graph({"nodes": [node], "links": []})
    baseline = client.post(base_url, json={"name": "Handover"}).json()

    deleted = client.delete(f"{base_url}/{baseline['id']}")
    assert deleted.status_code == 200
    assert [node["label"] for node in deleted.json()["graph"]["nodes"]] == ["Router"]
    assert client.get(base_url).json() == []
    assert client.delete(f"{base_url}/{baseline['id']}").status_code == 404
    assert client.get(f"{base_url}/{baseline['id']}/compare").status_code == 404

    assert client.post(f"{base_url}/restore", json={"baselines": [deleted.json()]}).json() == {"restored": 1}
    rows = client.get(base_url).json()
    assert [(row["name"], row["created_at"]) for row in rows] == [(baseline["name"], baseline["created_at"])]
    # Undoing twice cannot invent a second row for the same baseline.
    assert client.post(f"{base_url}/restore", json={"baselines": [deleted.json()]}).json() == {"restored": 0}
    assert len(client.get(base_url).json()) == 1
    assert client.post(f"{base_url}/restore", json={}).status_code == 422


def test_baseline_undo_survives_a_reused_id(temp_db):
    client = TestClient(app)
    base_url = "/api/topology/baselines"
    topology.save_graph({"nodes": [{"id": "r", "label": "Router"}], "links": []})
    first = client.post(base_url, json={"name": "First"}).json()
    snapshot = client.delete(f"{base_url}/{first['id']}").json()

    topology.save_graph({"nodes": [{"id": "s", "label": "Switch"}], "links": []})
    second = client.post(base_url, json={"name": "Second"}).json()
    # Deleting the only row frees its id, so the next save takes it and the undo must not.
    assert second["id"] == first["id"]
    assert client.post(f"{base_url}/restore", json={"baselines": [snapshot]}).json() == {"restored": 1}

    rows = client.get(base_url).json()
    assert [(row["name"], row["created_at"]) for row in rows] == [
        (second["name"], second["created_at"]), (first["name"], first["created_at"])]
    restored_id = next(row["id"] for row in rows if row["name"] == "First")
    # The restored row keeps its own map, so comparing it still reports the switch as new.
    report = client.get(f"{base_url}/{restored_id}/compare").json()
    assert sorted(change["action"] for change in report["changes"]) == ["added", "removed"]
