from fastapi.testclient import TestClient

from app import database as db
from app.config import settings
from app.main import app


def test_port_inventory_joins_interfaces_and_neighbors_and_preserves_notes(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "ports.db"))
    db.init_db()
    device = "192.0.2.1"
    db.upsert_target({"name": "Switch", "type": "snmp", "address": device})
    db.insert_sample("Switch", True, extra={"interfaces": [
        {"name": "GigabitEthernet0/1", "speed_bps": 1_000_000_000, "oper_status": "up"},
        {"name": "GigabitEthernet0/2", "oper_status": "down"},
    ]})
    db.insert_sample("Switch", False)
    db.replace_lldp_neighbors(device, [{"local_port": "Gi0/1", "neighbor_device": "Desk", "neighbor_port": "eth0"}])
    db.replace_cdp_neighbors(device, [{"local_port": "gi0/1", "neighbor_device": "Desk", "neighbor_port": "eth0"}])
    client = TestClient(app)
    assert client.get("/api/switch-ports/devices").json() == [device]
    rows = client.get("/api/switch-ports", params={"device": device}).json()
    assert len(rows) == 2
    assert rows[0]["speed_bps"] == 1_000_000_000
    assert {neighbor["protocol"] for neighbor in rows[0]["neighbors"]} == {"CDP", "LLDP"}
    assert rows[1]["speed_bps"] is None
    payload = {"device": device, "port": "Gi0/1", "note": "Desk uplink"}
    assert client.put("/api/switch-ports/note", json=payload).status_code == 204
    db.clear_lldp_neighbors()
    db.clear_cdp_neighbors()
    assert client.get("/api/switch-ports", params={"device": device}).json()[0]["note"] == "Desk uplink"
    assert client.put("/api/switch-ports/note", json={**payload, "note": ""}).status_code == 204
    assert db.port_notes(device) == {}
