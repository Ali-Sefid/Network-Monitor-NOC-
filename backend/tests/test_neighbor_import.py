"""CDP/LLDP neighbors onto the topology map, and clear-with-undo (no network)."""
import math

import pytest

from app import cdp, database as db, lldp, topology
from app.config import settings


@pytest.fixture()
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "import.db"))
    db.init_db()
    yield


@pytest.fixture()
def client(temp_db):
    from fastapi.testclient import TestClient

    from app.main import app
    return TestClient(app)  # no context manager: keep the collector stopped


def seed_cdp(device="10.0.0.254"):
    """The mock table is a core switch's view; .254 is that switch, not a neighbor."""
    rows = cdp.mock_neighbors(device)
    db.replace_cdp_neighbors(device, rows)
    return db.list_cdp_neighbors(device)


def by_address(graph):
    return {n["address"]: n for n in graph["nodes"] if n.get("address")}


# --- capability -> device shape ---------------------------------------------

@pytest.mark.parametrize("caps,expected", [
    (["Router"], "router"),
    (["Bridge", "Router"], "router"),
    (["Switch"], "switch"),
    (["Bridge"], "switch"),
    (["SR Bridge", "Mac Relay"], "switch"),
    (["WLAN AP"], "ap"),
    (["WLAN AP", "Bridge"], "ap"),
    (["Telephone"], "host"),
    (["Phone", "Host"], "host"),
    (["Station"], "host"),
    (["Other"], "generic"),
    ([], "generic"),
])
def test_device_type_from_capabilities(caps, expected):
    assert topology._device_type(caps) == expected


def test_device_type_falls_back_to_the_platform_text():
    # CDP reports an Aironet as a plain "Host"; the platform string is the clue.
    assert topology._device_type(["Host"], "Cisco Aironet 2802") == "ap"
    assert topology._device_type([], "Cisco ISR4451") == "router"
    assert topology._device_type(None, "") == "generic"


# --- importing ---------------------------------------------------------------

def test_import_creates_a_hub_and_one_node_per_neighbor(temp_db):
    rows = seed_cdp()
    res = topology.import_neighbors({"10.0.0.254": rows}, "cdp")
    g = res["graph"]
    assert res["devices"] == 1
    assert res["nodes_added"] == len(rows) + 1  # neighbors + the queried device
    assert res["links_added"] == len(rows)
    assert res["already_present"] == 0
    hub = by_address(g)["10.0.0.254"]
    assert hub["type"] == "switch" and hub["meta"]["cdp_queried"] is True
    assert {l["source"] for l in g["links"]} == {hub["id"]}
    assert len(g["nodes"]) == len(rows) + 1


def test_import_infers_types_and_keeps_the_port_pair_on_the_link(temp_db):
    res = topology.import_neighbors({"10.0.0.254": seed_cdp()}, "cdp")
    g = res["graph"]
    nodes = by_address(g)
    assert nodes["10.0.0.254"]["type"] == "switch"
    router = next(n for n in g["nodes"] if n["label"] == "Edge-RTR-01")
    assert router["type"] == "router"
    ap = next(n for n in g["nodes"] if n["label"] == "AP-01")
    assert ap["type"] == "ap"
    phone = next(n for n in g["nodes"] if n["label"] == "IP-Phone-01")
    assert phone["type"] == "host"
    link = next(l for l in g["links"] if l["target"] == router["id"])
    assert link["label"] == "Gi0/1 ↔ Gi0/0"
    assert link["kind"] == "ethernet"


@pytest.mark.parametrize("raw,short", [
    ("GigabitEthernet0/1", "Gi0/1"),
    ("TenGigabitEthernet1/0/48", "Te1/0/48"),
    ("FastEthernet0/24", "Fa0/24"),
    ("Port-channel10", "Po10"),
    ("eth0", "eth0"),
    ("ge-0/0/1", "ge-0/0/1"),
    ("", ""),
])
def test_port_names_are_abbreviated_for_link_labels(raw, short):
    assert topology._short_port(raw) == short


def test_link_label_copes_with_a_missing_remote_port(temp_db):
    rows = [{"local_port": "GigabitEthernet0/9", "neighbor_device": "quiet-peer",
             "neighbor_port": "", "neighbor_ip": "10.0.0.9", "capabilities": ["Host"]}]
    res = topology.import_neighbors({"10.0.0.254": rows}, "cdp")
    assert res["graph"]["links"][0]["label"] == "Gi0/9"


def test_import_records_provenance_without_persisting_live_fields(temp_db):
    topology.import_neighbors({"10.0.0.254": seed_cdp()}, "cdp")
    router = next(n for n in topology.get_graph()["nodes"] if n["label"] == "Edge-RTR-01")
    assert router["meta"]["cdp"] is True
    assert router["meta"]["reported_by"] == ["10.0.0.254"]
    assert router["meta"]["platform"] == "Cisco ISR4451"
    assert router["meta"]["capabilities"] == ["Router"]
    stored = db.get_topology_graph()
    assert all("status" not in n and "latency_ms" not in n for n in stored["nodes"])


def test_import_is_idempotent(temp_db):
    rows = seed_cdp()
    topology.import_neighbors({"10.0.0.254": rows}, "cdp")
    before = topology.get_graph()
    again = topology.import_neighbors({"10.0.0.254": rows}, "cdp")
    assert again["nodes_added"] == 0 and again["links_added"] == 0
    assert again["already_present"] == len(rows)
    assert again["graph"] == before


def test_import_never_moves_or_renames_existing_nodes(temp_db):
    topology.save_graph({"nodes": [
        {"id": "keep", "label": "My core", "type": "firewall", "address": "10.0.0.2",
         "x": 123.0, "y": -45.0, "meta": {"note": "operator"}},
    ], "links": []})
    topology.import_neighbors({"10.0.0.254": seed_cdp()}, "cdp")
    node = next(n for n in topology.get_graph()["nodes"] if n["id"] == "keep")
    assert (node["x"], node["y"]) == (123.0, -45.0)
    assert node["label"] == "My core" and node["type"] == "firewall"
    assert node["meta"]["note"] == "operator" and node["meta"]["cdp"] is True


def test_import_matches_by_name_when_the_neighbor_has_no_ip(temp_db):
    topology.save_graph({"nodes": [
        {"id": "n1", "label": "edge-rtr-01", "type": "router", "x": 10, "y": 10},
    ], "links": []})
    rows = [{"local_port": "Gi0/1", "neighbor_device": "Edge-RTR-01", "neighbor_port": "Gi0/0",
             "neighbor_ip": None, "capabilities": ["Router"]}]
    res = topology.import_neighbors({"10.0.0.9": rows}, "cdp")
    assert res["already_present"] == 1
    assert res["nodes_added"] == 1  # only the hub is new
    assert res["links_added"] == 1


def test_import_upgrades_a_generic_sweep_node_but_not_a_bound_one(temp_db):
    topology.save_graph({"nodes": [
        {"id": "sweep", "label": "10.0.0.3", "type": "generic", "address": "10.0.0.3",
         "x": 0, "y": 0, "meta": {"discovered": True}},
        {"id": "bound", "label": "Uplink", "type": "cloud", "address": "10.0.0.2",
         "target": "uplink", "x": 0, "y": 300},
    ], "links": []})
    topology.import_neighbors({"10.0.0.254": seed_cdp()}, "cdp")
    nodes = {n["id"]: n for n in topology.get_graph()["nodes"]}
    assert nodes["sweep"]["type"] == "switch"
    assert nodes["bound"]["type"] == "cloud"


def test_import_binds_neighbors_to_monitored_targets_for_live_status(temp_db):
    db.upsert_target({"name": "edge", "type": "ping", "address": "10.0.0.1"})
    db.insert_sample("edge", True, latency_ms=4.2)
    res = topology.import_neighbors({"10.0.0.254": seed_cdp()}, "cdp")
    router = next(n for n in res["graph"]["nodes"] if n["label"] == "Edge-RTR-01")
    assert router["target"] == "edge"
    assert router["status"] == "up" and router["latency_ms"] == 4.2


def test_import_hub_uses_the_monitored_target_name(temp_db):
    db.upsert_target({"name": "core-sw", "type": "snmp", "address": "10.0.0.254", "transport": "mock"})
    res = topology.import_neighbors({"10.0.0.254": seed_cdp()}, "cdp")
    hub = by_address(res["graph"])["10.0.0.254"]
    assert hub["label"] == "core-sw" and hub["target"] == "core-sw" and hub["type"] == "switch"


def test_a_device_reporting_itself_does_not_get_a_self_link(temp_db):
    # The LLDP mock advertises 10.0.0.1, which is the device we query in the demo.
    db.replace_lldp_neighbors("10.0.0.1", lldp.mock_neighbors("10.0.0.1"))
    res = topology.import_neighbors({"10.0.0.1": db.list_lldp_neighbors()}, "lldp")
    g = res["graph"]
    assert all(l["source"] != l["target"] for l in g["links"])
    assert res["already_present"] == 1
    assert res["nodes_added"] == len(lldp.mock_neighbors("10.0.0.1"))  # hub + 4 others


def test_lldp_import_uses_lldp_metadata(temp_db):
    db.replace_lldp_neighbors("10.0.0.1", lldp.mock_neighbors("10.0.0.1"))
    res = topology.import_neighbors({"10.0.0.1": db.list_lldp_neighbors()}, "lldp")
    ap = next(n for n in res["graph"]["nodes"] if n["label"] == "ap-01")
    assert ap["type"] == "ap"
    assert ap["meta"]["lldp"] is True and "cdp" not in ap["meta"]
    assert ap["meta"]["chassis_id"] and ap["meta"]["sys_desc"]


def test_both_protocols_merge_onto_one_node(temp_db):
    cdp_rows = [{"local_port": "Gi0/1", "neighbor_device": "peer", "neighbor_port": "Gi0/2",
                 "neighbor_ip": "10.0.0.5", "platform": "Cisco C9300", "capabilities": ["Switch"]}]
    lldp_rows = [{"local_port": "Gi0/1", "neighbor_device": "peer", "neighbor_port": "Gi0/2",
                  "neighbor_ip": "10.0.0.5", "chassis_id": "aa:bb", "sys_desc": "Arista",
                  "capabilities": ["Bridge", "Router"]}]
    topology.import_neighbors({"10.0.0.1": cdp_rows}, "cdp")
    res = topology.import_neighbors({"10.0.0.1": lldp_rows}, "lldp")
    assert res["nodes_added"] == 0 and res["links_added"] == 0
    peer = by_address(res["graph"])["10.0.0.5"]
    assert peer["meta"]["cdp"] is True and peer["meta"]["lldp"] is True
    assert peer["meta"]["capabilities"] == ["Bridge", "Router", "Switch"]
    assert peer["meta"]["platform"] == "Cisco C9300" and peer["meta"]["sys_desc"] == "Arista"


def test_multiple_devices_are_grouped_into_separate_hubs(temp_db):
    seed_cdp("10.0.0.254")
    seed_cdp("10.0.0.2")
    groups = {}
    for r in db.list_cdp_neighbors():
        groups.setdefault(r["device"], []).append(r)
    res = topology.import_neighbors(groups, "cdp")
    assert res["devices"] == 2
    nodes = by_address(res["graph"])
    assert "10.0.0.254" in nodes and "10.0.0.2" in nodes
    # .2 is both a queried device and a neighbor of .254 — one node, not two.
    hub2 = nodes["10.0.0.2"]
    assert hub2["meta"]["cdp_queried"] is True and hub2["meta"]["cdp"] is True
    assert hub2["meta"]["reported_by"] == ["10.0.0.2", "10.0.0.254"]
    touching = [l for l in res["graph"]["links"] if hub2["id"] in (l["source"], l["target"])]
    assert len(touching) == len(cdp.mock_neighbors("x"))  # 4 of its own + the uplink to .254
    assert res["nodes_added"] == len(cdp.mock_neighbors("x")) + 1


def test_new_nodes_are_spread_out_and_clear_of_existing_ones(temp_db):
    topology.save_graph({"nodes": [
        {"id": "fixed", "label": "Fixed", "type": "server", "x": 0.0, "y": 220.0},
    ], "links": []})
    res = topology.import_neighbors({"10.0.0.254": seed_cdp()}, "cdp")
    nodes = res["graph"]["nodes"]
    for i, a in enumerate(nodes):
        for b in nodes[i + 1:]:
            assert math.hypot(a["x"] - b["x"], a["y"] - b["y"]) >= topology.NODE_CLEARANCE - 0.5


def test_import_rejects_an_unknown_protocol(temp_db):
    with pytest.raises(ValueError):
        topology.import_neighbors({"10.0.0.1": []}, "ospf")


def test_import_ignores_empty_and_nameless_rows(temp_db):
    res = topology.import_neighbors({"10.0.0.1": [], "": [{"neighbor_device": "x"}],
                                     "10.0.0.2": [{"neighbor_device": "  ", "neighbor_ip": ""}]}, "cdp")
    assert res["devices"] == 0 and res["nodes_added"] == 0
    assert res["graph"]["nodes"] == []


def test_import_survives_a_huge_neighbor_table(temp_db):
    rows = [{"local_port": f"Gi0/{i}", "neighbor_device": f"peer-{i}", "neighbor_port": "Gi0/1",
             "neighbor_ip": f"10.1.{i // 250}.{i % 250 + 1}", "capabilities": ["Host"]}
            for i in range(300)]
    res = topology.import_neighbors({"10.0.0.254": rows}, "cdp")
    assert res["nodes_added"] == 301
    assert len(res["graph"]["nodes"]) == 301
    assert len({(n["x"], n["y"]) for n in res["graph"]["nodes"]}) == 301


# --- clear + restore ---------------------------------------------------------

def test_clear_hosts_returns_the_snapshot_and_restore_puts_it_back(temp_db):
    db.upsert_discovered_host("192.168.200.10", "pc.lan", 2.5, 7)
    db.upsert_deep_scan("192.168.200.10", None, [{"port": 22, "protocol": "tcp", "service": "ssh"}], "Linux")
    before = db.list_discovered_hosts()
    snapshot = db.clear_discovered_hosts()
    assert snapshot == before
    assert db.list_discovered_hosts() == []
    assert db.restore_discovered_hosts(snapshot) == 1
    after = db.list_discovered_hosts()
    assert after == before
    assert after[0]["open_ports"][0]["port"] == 22
    assert after[0]["scan_id"] == 7 and after[0]["os_guess"] == "Linux"


def test_restore_hosts_skips_rubbish_and_keeps_a_rescanned_row(temp_db):
    db.upsert_discovered_host("192.168.200.10", "old", 1.0, 1)
    snapshot = db.clear_discovered_hosts()
    db.upsert_discovered_host("192.168.200.10", "rescanned", 9.0, 2)
    assert db.restore_discovered_hosts(snapshot + [{"ip": "not-an-ip"}, {}, {"ip": "192.168.200.11"}]) == 1
    hosts = {h["ip"]: h for h in db.list_discovered_hosts()}
    assert hosts["192.168.200.10"]["hostname"] == "rescanned"
    assert "192.168.200.11" in hosts


def test_clear_and_restore_cdp_neighbors(temp_db):
    seed_cdp("10.0.0.1")
    seed_cdp("10.0.0.2")
    before = db.list_cdp_neighbors()
    snapshot = db.clear_cdp_neighbors()
    assert snapshot == before and db.list_cdp_neighbors() == []
    assert db.restore_cdp_neighbors(snapshot) == len(before)
    restored = db.list_cdp_neighbors()
    assert [(r["device"], r["local_port"], r["neighbor_device"], r["seen_at"]) for r in restored] == \
           [(r["device"], r["local_port"], r["neighbor_device"], r["seen_at"]) for r in before]
    assert all(isinstance(r["capabilities"], list) for r in restored)


def test_restore_cdp_does_not_duplicate_a_requeried_row(temp_db):
    seed_cdp()
    snapshot = db.clear_cdp_neighbors()
    seed_cdp()  # operator re-queried before hitting undo
    fresh = db.list_cdp_neighbors()
    assert db.restore_cdp_neighbors(snapshot) == 0
    assert len(db.list_cdp_neighbors()) == len(fresh)


def test_restore_cdp_skips_incomplete_rows(temp_db):
    assert db.restore_cdp_neighbors([{}, {"device": "10.0.0.1"},
                                     {"device": "10.0.0.1", "local_port": "Gi0/1"}]) == 0


def test_clear_and_restore_lldp_neighbors(temp_db):
    db.replace_lldp_neighbors("10.0.0.1", lldp.mock_neighbors("10.0.0.1"))
    before = db.list_lldp_neighbors()
    snapshot = db.clear_lldp_neighbors()
    assert snapshot == before and db.list_lldp_neighbors() == []
    assert db.restore_lldp_neighbors(snapshot) == len(before)
    after = db.list_lldp_neighbors()
    assert [r["chassis_id"] for r in after] == [r["chassis_id"] for r in before]
    assert [r["sys_desc"] for r in after] == [r["sys_desc"] for r in before]


def test_clearing_one_list_leaves_the_others_alone(temp_db):
    db.upsert_discovered_host("192.168.200.10", "pc", 1.0, 1)
    seed_cdp()
    db.replace_lldp_neighbors("10.0.0.1", lldp.mock_neighbors("10.0.0.1"))
    db.clear_cdp_neighbors()
    assert db.list_discovered_hosts() and db.list_lldp_neighbors()
    db.clear_lldp_neighbors()
    assert db.list_discovered_hosts()


# --- API ---------------------------------------------------------------------

def test_api_import_all_cdp_neighbors(client):
    seed_cdp()
    r = client.post("/api/topology/neighbors", json={"protocol": "cdp"})
    assert r.status_code == 200
    body = r.json()
    assert body["nodes_added"] == len(cdp.mock_neighbors("x")) + 1
    assert client.get("/api/topology").json() == body["graph"]


def test_api_import_a_single_neighbor(client):
    rows = seed_cdp()
    one = next(r for r in rows if r["neighbor_device"] == "Edge-RTR-01")
    body = client.post("/api/topology/neighbors", json={"protocol": "cdp", "ids": [one["id"]]}).json()
    assert body["nodes_added"] == 2 and body["links_added"] == 1
    labels = {n["label"] for n in body["graph"]["nodes"]}
    assert labels == {"Edge-RTR-01", "10.0.0.254"}


def test_api_import_lldp(client):
    db.replace_lldp_neighbors("10.0.0.1", lldp.mock_neighbors("10.0.0.1"))
    body = client.post("/api/topology/neighbors", json={"protocol": "lldp"}).json()
    assert body["devices"] == 1 and body["nodes_added"] == len(lldp.mock_neighbors("x"))


def test_api_import_rejects_bad_protocol_and_missing_rows(client):
    assert client.post("/api/topology/neighbors", json={"protocol": "ospf"}).status_code == 422
    assert client.post("/api/topology/neighbors", json={}).status_code == 422
    assert client.post("/api/topology/neighbors", json={"protocol": "cdp"}).json()["nodes_added"] == 0
    seed_cdp()
    assert client.post("/api/topology/neighbors",
                       json={"protocol": "cdp", "ids": [999999]}).status_code == 404


def test_api_clear_and_undo_hosts(client):
    db.upsert_discovered_host("192.168.200.10", "pc.lan", 2.5, 1)
    cleared = client.delete("/api/discovery/hosts")
    assert cleared.status_code == 200
    snapshot = cleared.json()["hosts"]
    assert len(snapshot) == 1 and snapshot[0]["hostname"] == "pc.lan"
    assert client.get("/api/discovery").json()["hosts"] == []
    assert client.post("/api/discovery/hosts/restore", json={"hosts": snapshot}).json() == {"restored": 1}
    assert len(client.get("/api/discovery").json()["hosts"]) == 1
    assert client.post("/api/discovery/hosts/restore", json={"hosts": "nope"}).status_code == 422


def test_api_clear_and_undo_cdp(client):
    seed_cdp()
    snapshot = client.delete("/api/discovery/cdp/neighbors").json()["neighbors"]
    assert len(snapshot) == len(cdp.mock_neighbors("x"))
    assert client.get("/api/discovery/cdp").json()["neighbors"] == []
    assert client.post("/api/discovery/cdp/neighbors/restore",
                       json={"neighbors": snapshot}).json() == {"restored": len(snapshot)}
    assert len(client.get("/api/discovery/cdp").json()["neighbors"]) == len(snapshot)
    assert client.post("/api/discovery/cdp/neighbors/restore", json={}).status_code == 422


def test_api_clear_and_undo_lldp(client):
    db.replace_lldp_neighbors("10.0.0.1", lldp.mock_neighbors("10.0.0.1"))
    snapshot = client.delete("/api/discovery/lldp/neighbors").json()["neighbors"]
    assert client.get("/api/discovery/lldp").json()["neighbors"] == []
    assert client.post("/api/discovery/lldp/neighbors/restore",
                       json={"neighbors": snapshot}).json() == {"restored": len(snapshot)}
    assert len(client.get("/api/discovery/lldp").json()["neighbors"]) == len(snapshot)
    assert client.post("/api/discovery/lldp/neighbors/restore", json={}).status_code == 422


def test_api_import_then_clear_keeps_the_map(client):
    seed_cdp()
    client.post("/api/topology/neighbors", json={"protocol": "cdp"})
    client.delete("/api/discovery/cdp/neighbors")
    # Clearing the discovery table is not a map edit — the map keeps its devices.
    assert len(client.get("/api/topology").json()["nodes"]) == len(cdp.mock_neighbors("x")) + 1