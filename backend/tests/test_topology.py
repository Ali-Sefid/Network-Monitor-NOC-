"""Tests for the topology graph (DB-backed, no network)."""
import pytest

from app import database as db
from app import topology
from app.config import settings


@pytest.fixture()
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "topo.db"))
    db.init_db()
    yield


def test_empty_graph(temp_db):
    g = topology.get_graph()
    assert g == {"nodes": [], "links": []}


def test_auto_graph_builds_from_targets(temp_db):
    db.upsert_target({"name": "r1", "type": "ping", "address": "1.1.1.1"})
    db.upsert_target({"name": "sw", "type": "snmp", "address": "10.0.0.2", "transport": "mock"})
    g = topology.auto_graph()
    ids = {n["id"] for n in g["nodes"]}
    assert "core" in ids and "cloud" in ids
    labeled = {n["label"] for n in g["nodes"]}
    assert {"r1", "sw"} <= labeled
    # cloud->core plus core->each target
    assert len(g["links"]) == 3
    sw = next(n for n in g["nodes"] if n["label"] == "sw")
    assert sw["type"] == "switch"
    assert sw["target"] == "sw"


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