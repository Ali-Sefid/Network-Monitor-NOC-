import pytest

from app import alerts
from app import database as db
from app.config import settings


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