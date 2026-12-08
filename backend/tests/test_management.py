"""Tests for runtime target management + settings (DB-backed, no network)."""
import asyncio
import time
from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient

from app import database as db
from app import runtime, scheduler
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


def test_pause_stops_checks_and_resume_collects_again(temp_db, monkeypatch):
    name = "HQ/Core Switch"
    db.upsert_target({"name": name, "type": "snmp", "address": "127.0.0.1", "transport": "mock"})
    db.insert_sample(name, True)
    checked = []

    def check(target):
        checked.append(target["name"])
        return {"target": target["name"], "up": True}

    monkeypatch.setattr(scheduler, "collect_target", check)
    client = TestClient(app)
    url = f"/api/targets/{quote(name, safe='')}"
    assert client.patch(f"{url}/monitoring", json={"paused": True}).json() == {"paused": True}
    assert client.post(f"{url}/snmp/query", json={"oid": "1.3.6.1.2.1.1.5.0"}).status_code == 409
    db.init_db()  # The pause is durable.
    assert client.get("/api/targets").json()[0]["paused"]
    asyncio.run(scheduler.run_once(db.list_targets()))
    assert checked == [] and len(db.history(name, 60)) == 1

    assert client.patch(f"{url}/monitoring", json={"paused": False}).json() == {"paused": False}
    asyncio.run(scheduler.run_once(db.list_targets()))
    assert checked == [name] and len(db.history(name, 60)) == 2


def test_pause_and_resume_discard_an_inflight_sample(temp_db, monkeypatch):
    db.upsert_target({"name": "r1", "type": "ping", "address": "127.0.0.1"})

    def check(target):
        db.set_monitoring_paused("r1", True)
        db.set_monitoring_paused("r1", False)
        return {"target": target["name"], "up": False}

    monkeypatch.setattr(scheduler, "collect_target", check)
    asyncio.run(scheduler.run_once(db.list_targets()))
    assert db.history("r1", 60) == []


def test_pause_does_not_count_as_downtime(temp_db, monkeypatch):
    ts = int(time.time() // 3600 * 3600) + 60
    monkeypatch.setattr(time, "time", lambda: ts + 600)
    db.upsert_target({"name": "r1", "type": "ping", "address": "127.0.0.1"})
    with db.get_conn() as conn:
        conn.execute("INSERT INTO samples(target, ts, up) VALUES ('r1', ?, 0)", (ts,))
        conn.execute("INSERT INTO monitoring_pauses(target, ts) VALUES ('r1', ?)", (ts + 30,))
        conn.execute("INSERT INTO samples(target, ts, up) VALUES ('r1', ?, 1)", (ts + 590,))
    report = db.uptime_report(1, 99.9)["targets"][0]
    assert report["samples"] == 2 and report["downtime_seconds"] == 30


def test_address_edit_discards_inflight_sample_for_old_device(temp_db, monkeypatch):
    db.upsert_target({"name": "r1", "type": "ping", "address": "127.0.0.1"})

    def check(target):
        db.upsert_target({**target, "address": "127.0.0.2"})
        return {"target": target["name"], "up": False}

    monkeypatch.setattr(scheduler, "collect_target", check)
    asyncio.run(scheduler.run_once(db.list_targets()))
    assert db.history("r1", 60) == []


def test_partial_target_edit_preserves_required_config(temp_db):
    client = TestClient(app)
    db.upsert_target({"name": "r1", "type": "ping", "address": "127.0.0.1"})
    db.upsert_target({"name": "sw", "type": "snmp", "address": "mock", "transport": "mock",
                      "community": "secret", "port": 161})

    edited = client.put("/api/targets/r1", json={"address": "127.0.0.2"})
    assert edited.status_code == 200
    assert edited.json()["type"] == "ping"
    assert db.get_target("r1")["address"] == "127.0.0.2"

    edited = client.put("/api/targets/sw", json={"address": "mock-edited"})
    assert edited.status_code == 200
    stored = db.get_target("sw")
    assert stored["type"] == "snmp" and stored["transport"] == "mock"
    assert stored["community"] == "secret" and stored["port"] == 161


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


def test_clearing_history_leaves_the_device_alone(temp_db):
    """History clearing is a POST action so DELETE stays unambiguous for slash names."""
    client = TestClient(app)
    for name in ("r1", "HQ/Core"):
        db.upsert_target({"name": name, "type": "ping", "address": "1.1.1.1"})
        db.insert_sample(name, True, latency_ms=5)
    cleared = client.post(f"/api/targets/{quote('HQ/Core', safe='')}/history/clear")
    assert cleared.json() == {"target": "HQ/Core", "samples": 1, "alerts": 0, "rollups": 0}
    assert sorted(t["name"] for t in db.list_targets()) == ["HQ/Core", "r1"]
    assert db.history("HQ/Core", 60) == [] and len(db.history("r1", 60)) == 1


def test_target_ending_in_history_can_be_cleared_and_deleted(temp_db):
    client = TestClient(app)
    name = "DC-01/history"
    db.upsert_target({"name": name, "type": "ping", "address": "127.0.0.1"})
    db.insert_sample(name, True, latency_ms=5)
    path = f"/api/targets/{quote(name, safe='')}"

    cleared = client.post(f"{path}/history/clear")
    assert cleared.status_code == 200
    assert db.get_target(name) is not None and db.history(name, 60) == []
    assert client.delete(path).status_code == 204
    assert db.get_target(name) is None


def test_undoing_a_delete_restores_the_record_too(temp_db):
    """The row without its samples is a device with a blank chart: Manage's Undo promises
    the device back, so the buffered record comes back with it."""
    client = TestClient(app)
    db.upsert_target({"name": "r1", "type": "ping", "address": "1.1.1.1"})
    for up in (True, False, True):
        db.insert_sample("r1", bool(up), latency_ms=5)
    db.open_alert("r1", "down", "test")
    client.delete("/api/targets/r1")
    assert db.get_target("r1") is None and db.active_alerts() == []

    assert client.post("/api/targets/r1/restore").json()["name"] == "r1"
    assert len(db.history("r1", 60)) == 3
    assert [a["target"] for a in db.active_alerts()] == ["r1"]
    # a second Undo would resurrect nothing, and must not hand back the same rows twice
    assert client.post("/api/targets/r1/restore").status_code == 409


def test_restore_reports_the_history_it_actually_brought_back(temp_db):
    """The panel promises the record back, so the answer has to say how much of that
    promise the short-lived buffer could keep — 0 after a restart, not a silent blank chart."""
    client = TestClient(app)
    db.upsert_target({"name": "bare", "type": "ping", "address": "1.1.1.1"})
    db.upsert_target({"name": "full", "type": "ping", "address": "1.1.1.2"})
    for _ in range(2):
        db.insert_sample("full", True, latency_ms=5)
    db.open_alert("full", "down", "test")

    client.delete("/api/targets/bare")
    assert client.post("/api/targets/bare/restore").json()["history"] == 0
    client.delete("/api/targets/full")
    assert client.post("/api/targets/full/restore").json()["history"] == 3


def test_seed_only_when_empty(temp_db):
    db.seed_targets_if_empty([{"name": "a", "type": "ping", "address": "1.1.1.1"}])
    db.seed_targets_if_empty([{"name": "b", "type": "ping", "address": "2.2.2.2"}])
    names = [t["name"] for t in db.list_targets()]
    assert names == ["a"]  # second seed ignored because DB not empty


@pytest.mark.parametrize("raw", [
    '{"latency_threshold_ms":NaN}',
    '{"latency_threshold_ms":Infinity}',
    '{"sla_target_pct":NaN}',
    '{"sla_target_pct":Infinity}',
])
def test_settings_reject_non_finite_numbers(temp_db, raw):
    client = TestClient(app)
    response = client.put("/api/settings", content=raw, headers={"content-type": "application/json"})
    assert response.status_code == 422
    assert runtime.get_runtime()["latency_threshold_ms"] == settings.latency_threshold_ms
    assert runtime.get_runtime()["sla_target_pct"] == settings.sla_target_pct


def test_settings_override_runtime(temp_db):
    assert runtime.get_runtime()["interval_seconds"] == settings.interval_seconds
    db.set_settings_overrides({"interval_seconds": 42})
    assert runtime.get_runtime()["interval_seconds"] == 42
