"""Tests for runtime target management + settings (DB-backed, no network)."""
from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient

from app import database as db
from app import runtime
from app.config import settings
from app.main import app
from app.targets import validate_target


@pytest.fixture()
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "mgmt.db"))
    db.init_db()
    yield


def test_validate_rejects_bad_type():
    with pytest.raises(ValueError):
        validate_target({"name": "x", "type": "carrier-pigeon", "address": "1.2.3.4"})


def test_validate_requires_address_for_ping():
    with pytest.raises(ValueError):
        validate_target({"name": "x", "type": "ping", "address": ""})


def test_validate_snmp_defaults_and_mock():
    t = validate_target({"name": "sw", "type": "snmp", "address": "10.0.0.1"})
    assert t["transport"] == "pysnmp"
    m = validate_target({"name": "sw", "type": "snmp", "address": "mock", "transport": "mock"})
    assert m["transport"] == "mock"


def test_target_crud_roundtrip(temp_db):
    db.upsert_target({"name": "r1", "type": "ping", "address": "1.1.1.1"})
    assert db.get_target("r1")["address"] == "1.1.1.1"
    db.upsert_target({"name": "r1", "type": "ping", "address": "9.9.9.9"})
    assert db.get_target("r1")["address"] == "9.9.9.9"
    assert len(db.list_targets()) == 1
    db.delete_target("r1")
    assert db.get_target("r1") is None


def test_target_with_slash_can_be_managed(temp_db):
    client = TestClient(app)
    name = "HQ/Core Switch"
    path = f"/api/targets/{quote(name, safe='')}"
    target = {"name": name, "type": "snmp", "address": "mock", "transport": "mock"}

    assert client.post("/api/targets", json=target).status_code == 201
    assert client.get(f"{path}/history").status_code == 200
    assert client.get(f"{path}/bandwidth").status_code == 200
    query = client.post(f"{path}/snmp/query", json={"oid": "1.3.6.1.2.1.1.5.0"})
    assert query.status_code == 422  # Mock targets cannot query a real agent.
    assert client.put(path, json={**target, "address": "edited"}).json()["address"] == "edited"
    assert client.delete(path).status_code == 204
    restored = client.post(f"{path}/restore")
    assert restored.status_code == 200
    assert restored.json()["name"] == name


def test_targets_list_uses_latest_reading_and_keeps_unsampled_targets(temp_db):
    for name in ("current", "waiting"):
        db.upsert_target({"name": name, "type": "host", "address": "localhost"})
    with db.get_conn() as conn:
        conn.executemany(
            "INSERT INTO samples(target, ts, up) VALUES (?, ?, ?)",
            [("current", 20, 0), ("current", 20, 1), ("current", 10, 0), ("orphan", 30, 1)],
        )

    latest = db.latest_monitored_samples()
    assert [(row["target"], row["up"]) for row in latest] == [("current", 1)]
    targets = {row["name"]: row["latest"] for row in TestClient(app).get("/api/targets").json()}
    assert targets == {"current": latest[0], "waiting": None}


def test_snmp_config_persisted(temp_db):
    db.upsert_target({"name": "sw", "type": "snmp", "address": "10.0.0.1",
                      "transport": "mock", "community": "secret", "port": 161})
    t = db.get_target("sw")
    assert t["transport"] == "mock"
    assert t["community"] == "secret"
    assert t["port"] == 161


def test_delete_target_cleans_history(temp_db):
    db.upsert_target({"name": "r1", "type": "ping", "address": "1.1.1.1"})
    db.insert_sample("r1", True, latency_ms=5)
    db.open_alert("r1", "down", "test")
    db.delete_target("r1")
    assert db.history("r1", 60) == []
    assert db.active_alerts() == []


def test_seed_only_when_empty(temp_db):
    db.seed_targets_if_empty([{"name": "a", "type": "ping", "address": "1.1.1.1"}])
    db.seed_targets_if_empty([{"name": "b", "type": "ping", "address": "2.2.2.2"}])
    names = [t["name"] for t in db.list_targets()]
    assert names == ["a"]  # second seed ignored because DB not empty


def test_settings_override_runtime(temp_db):
    assert runtime.get_runtime()["interval_seconds"] == settings.interval_seconds
    db.set_settings_overrides({"interval_seconds": 42})
    assert runtime.get_runtime()["interval_seconds"] == 42
