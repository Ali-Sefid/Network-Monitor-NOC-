import pytest
from fastapi.testclient import TestClient

from app import cable_history, database as db, discovery_coverage, network_census, service_impact
from app.config import settings
from app.main import app


@pytest.fixture(autouse=True)
def temporary_db(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "intelligence.db"))
    db.init_db()


SCOPE = "192.0.2.0/28"
MAC = "00:12:34:56:78:90"
OTHER_MAC = "00:12:34:56:78:91"


def leases(*rows):
    return "ip,mac,hostname\n" + "\n".join(",".join(row) for row in rows)


def test_census_matches_by_mac_persists_owner_and_ignores_duplicate_import():
    client = TestClient(app)
    first = leases(("192.0.2.2", MAC, "files"), ("192.0.3.8", OTHER_MAC, "outside"))
    initial = client.post("/api/discovery/census", json={"range": SCOPE, "csv": first}).json()
    assert len(initial["leases"]) == 1
    assert initial["leases"][0]["change"] == "baseline"
    assert client.put("/api/discovery/census/owner", json={"range": SCOPE, "mac": MAC, "owner": "IT"}).status_code == 200
    next_csv = leases(("192.0.2.3", MAC.replace(":", "-"), "files"), ("192.0.2.4", OTHER_MAC, "ap-4"))
    data = network_census.import_csv(SCOPE, next_csv)
    assert [(row["change"], row["previous_ip"], row["owner"]) for row in data["leases"]] == [
        ("moved", "192.0.2.2", "IT"), ("new", None, ""),
    ]
    assert network_census.import_csv(SCOPE, next_csv) == data
    network_census.import_csv(SCOPE, leases(("192.0.2.4", OTHER_MAC, "ap-4")))
    returned = network_census.import_csv(SCOPE, next_csv)
    assert returned["leases"][0]["change"] == "returned"
    assert returned["leases"][0]["owner"] == "IT"


def test_census_flags_duplicate_addresses_and_rejects_bad_csv_atomically():
    state = network_census.import_csv(SCOPE, leases(("192.0.2.2", MAC, "a"), ("192.0.2.2", OTHER_MAC, "b")))
    assert all(row["change"] == "ambiguous" for row in state["leases"])
    with pytest.raises(ValueError, match="Invalid MAC"):
        network_census.import_csv(SCOPE, leases(("192.0.2.3", "bad", "a")))
    assert network_census.get(SCOPE) == state


def test_cable_capture_excludes_mock_and_only_reports_unambiguous_moves():
    neighbor = {"local_port": "GigabitEthernet0/1", "neighbor_device": "AP-1",
                "chassis_id": MAC, "neighbor_ip": "192.0.2.4"}
    db.replace_lldp_neighbors("192.0.2.1", [neighbor])
    db.replace_cdp_neighbors("192.0.2.2", [{**neighbor, "local_port": "Gi0/3"}], mock=True)
    assert cable_history.capture()["neighbors"] == 1
    db.replace_lldp_neighbors("192.0.2.1", [])
    db.replace_lldp_neighbors("192.0.2.3", [{**neighbor, "local_port": "Gi0/2"}])
    history = cable_history.capture()
    assert len(history["moves"]) == 1
    move = history["moves"][0]
    assert (move["before"]["device"], move["before"]["port"]) == ("192.0.2.1", "gi0/1")
    assert (move["after"]["device"], move["after"]["port"]) == ("192.0.2.3", "gi0/2")
    assert move["before"]["seen_at"] < move["after"]["seen_at"]
    assert cable_history.capture()["moves"] == history["moves"]
    db.replace_lldp_neighbors("192.0.2.1", [neighbor])
    with pytest.raises(ValueError, match="no unambiguous"):
        cable_history.capture()
    assert cable_history.get()["moves"] == history["moves"]


def test_coverage_counts_completed_checks_and_deduplicates_evidence():
    network_census.import_csv(SCOPE, leases(("192.0.2.2", MAC, "files"), ("192.0.2.5", OTHER_MAC, "ap")))
    scan_id = db.create_scan("192.0.2.1-3", 3)
    db.finish_scan(scan_id, "done", 3, 1)
    incomplete = db.create_scan("192.0.2.4-10", 7)
    db.finish_scan(incomplete, "cancelled", 1, 0)
    db.upsert_discovered_host("192.0.2.2", "files", 2, scan_id)
    db.upsert_deep_scan("192.0.2.7", None, [], None)
    db.replace_lldp_neighbors("192.0.2.1", [{"local_port": "Gi0/1", "neighbor_device": "AP", "neighbor_ip": "192.0.2.5"}])
    db.replace_cdp_neighbors("192.0.2.2", [{"local_port": "Gi0/2", "neighbor_device": "mock", "neighbor_ip": "192.0.2.8"}], mock=True)
    row = discovery_coverage.report(SCOPE)[0]
    assert (row["total"], row["swept"], row["sweep_seen"], row["dhcp_seen"], row["neighbor_seen"], row["observed"]) == (14, 3, 1, 2, 1, 2)


def test_service_dependencies_follow_renames_and_support_reversible_archiving():
    db.upsert_target({"name": "Core", "type": "ping", "address": "192.0.2.1"})
    client = TestClient(app)
    response = client.post("/api/topology/services", json={"name": "Phones", "owner": "Voice", "targets": ["Core", "Core"]})
    assert response.status_code == 200
    service = response.json()[0]
    assert service["targets"] == ["Core"]
    assert client.post("/api/topology/services", json={"name": "phones", "targets": ["Core"]}).status_code == 422
    db.rename_target("Core", "Core A")
    assert service_impact.get()[0]["targets"] == ["Core A"]
    archived = client.put(f"/api/topology/services/{service['id']}/archived", json={"archived": True})
    assert archived.json()[0]["archived"] == 1
    assert service_impact.set_archived(service["id"], False)[0]["owner"] == "Voice"
    db.delete_target("Core A")
    assert service_impact.get()[0]["targets"] == ["Core A"]
    assert client.post("/api/topology/services", json={"name": "Bad", "targets": ["Missing"]}).status_code == 422
