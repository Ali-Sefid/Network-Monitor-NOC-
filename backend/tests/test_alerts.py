import time

import pytest
from fastapi.testclient import TestClient

from app import alerts
from app import database as db
from app.config import settings
from app.main import app
from app import ilo, notifications


@pytest.fixture()
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "test.db"))
    monkeypatch.setattr(settings, "down_after_samples", 3)
    monkeypatch.setattr(settings, "latency_threshold_ms", 500.0)
    db.init_db()
    alerts._fail_counts.clear()
    alerts._latency_opened_at.clear()
    yield
    alerts._fail_counts.clear()
    alerts._latency_opened_at.clear()


def _sample(target="r1", up=True, latency=10.0):
    return {"target": target, "up": up, "latency_ms": latency,
            "status_code": None, "cpu": None, "mem": None}


def test_maintenance_mutes_delivery_and_acknowledgement_keeps_incident_active(temp_db, monkeypatch):
    db.upsert_target({"name": "r1", "type": "ping", "address": "127.0.0.1"})
    client = TestClient(app)
    now = time.time()
    response = client.post("/api/maintenance", json={
        "target": "r1", "starts_at": now - 5, "ends_at": now + 60, "reason": "Switch upgrade",
    })
    assert response.status_code == 201
    window_id = response.json()["id"]
    cfg = {channel: {"enabled": channel == "webhook"} for channel in notifications.CHANNELS}
    sent = []
    monkeypatch.setattr(notifications, "_effective_config", lambda: cfg)
    monkeypatch.setattr(notifications._executor, "submit", lambda *args: sent.append(args))
    alerts.evaluate(_sample(latency=900))
    row = client.get("/api/alerts").json()["active"][0]
    assert row["notification_muted"] and not sent
    notifications.notify("Unrelated target", "down", "other")
    assert len(sent) == 1
    endpoint = f"/api/alerts/{row['id']}/acknowledge"
    assert client.post(endpoint, json={"operator": " Alice "}).json()["acknowledged_by"] == "Alice"
    assert client.post(endpoint, json={"operator": "Bob"}).json()["acknowledged_by"] == "Alice"
    assert client.delete(f"/api/maintenance/{window_id}").status_code == 204
    assert client.get("/api/maintenance").json() == []
    row = db.active_alerts()[0]
    assert row["notification_muted"] and row["acknowledged_at"]
    db.restore_target_history("r1", db.clear_target_history("r1"))
    assert db.active_alerts()[0]["acknowledged_by"] == "Alice"


def test_ilo_hardware_and_thermal_alerts_do_not_depend_on_reachability(temp_db):
    thermal = {
        "Fans": [{"Name": "Fan 2", "Status": {"Health": "Critical"}}],
        "Temperatures": [{"Name": "CPU 1", "ReadingCelsius": 83, "UpperThresholdCritical": 80}],
    }
    system = {"Status": {"Health": "OK"}}
    sample = {**_sample(latency=None), "extra": ilo.parse_documents({}, system, thermal=thermal)}
    alerts.evaluate(sample)
    active = {row["kind"]: row["message"] for row in db.active_alerts()}
    assert set(active) == {"hardware", "thermal"}
    assert "Fan 2" in active["hardware"] and "CPU 1" in active["thermal"]
    alerts.evaluate({**sample, "up": False, "extra": None})
    assert len(db.active_alerts()) == 2
    thermal["Fans"][0]["Status"]["Health"] = "OK"
    thermal["Temperatures"][0]["ReadingCelsius"] = 72
    alerts.evaluate({**sample, "extra": ilo.parse_documents({}, system, thermal=thermal)})
    assert db.active_alerts() == []


def test_down_alert_after_threshold(temp_db):
    for _ in range(2):
        alerts.evaluate(_sample(up=False))
    assert db.active_alerts() == []  # not yet
    alerts.evaluate(_sample(up=False))  # 3rd failure
    active = db.active_alerts()
    assert len(active) == 1
    assert active[0]["kind"] == "down"


def test_recovery_resolves_alert(temp_db):
    for _ in range(3):
        alerts.evaluate(_sample(up=False))
    assert len(db.active_alerts()) == 1
    alerts.evaluate(_sample(up=True))
    assert db.active_alerts() == []


def test_latency_alert_and_resolve(temp_db):
    alerts.evaluate(_sample(latency=900.0))
    assert any(a["kind"] == "latency" for a in db.active_alerts())
    alerts.evaluate(_sample(latency=20.0))
    assert db.active_alerts() == []


def test_a_sample_without_a_latency_clears_the_stale_alert(temp_db):
    """An snmp/tcp target never reports latency; the alert must not sit open forever."""
    alerts.evaluate(_sample(latency=900.0))
    assert any(a["kind"] == "latency" for a in db.active_alerts())
    alerts.evaluate({"target": "r1", "up": True, "latency_ms": None,
                     "status_code": None, "cpu": None, "mem": None})
    assert db.active_alerts() == []


def test_a_sample_without_a_latency_does_not_open_an_alert(temp_db):
    alerts.evaluate({"target": "r1", "up": True, "latency_ms": None,
                     "status_code": None, "cpu": None, "mem": None})
    assert db.active_alerts() == []


def test_host_incident_defers_guest_alert_until_host_recovers(temp_db, monkeypatch):
    from app.scheduler import _persist

    monkeypatch.setattr(notifications, "notify", lambda *args: None)
    parents = {"guest": "host"}
    for _ in range(3):
        _persist([_sample("guest", False, None), _sample("host", False, None)], parents)
    incident, = db.active_alerts()
    assert incident["target"] == "host"
    assert "1 affected VMs: guest" in incident["message"]
    _persist([_sample("guest", False, None), _sample("host", True, None)], parents)
    incident, = db.active_alerts()
    assert incident["target"] == "guest"
