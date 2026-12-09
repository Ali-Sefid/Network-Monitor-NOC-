import asyncio

from app import capacity, database as db, ilo
from app.config import settings


def test_forecast_window_and_resize(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "monitor.db"))
    db.init_db()

    def forecast(hour, free, size=200):
        store = {"moid": "ds", "capacity_gb": size, "free_gb": free, "accessible": True}
        capacity.record({"source": "example", "collected_at": 3600 * hour, "datastores": [store]})
        return store.get("forecast")

    assert forecast(1, 120) is None
    assert forecast(13, 110) is None
    assert forecast(25, 100)["days_left"] == 5
    assert forecast(26, 200, 300) is None


def test_read_simulated_ilo_events():
    result = asyncio.run(ilo.collect({"address": "localhost", "transport": "mock"}, logs=True))
    assert result["events"][0]["message"] == "Power supply input lost"


def test_location_failure_keeps_last_success(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "monitor.db"))
    db.init_db()
    db.upsert_target({"name": "switch", "address": "127.0.0.1", "type": "ping"})
    row = {"target": "switch", "up": True, "observed_at": 100, "latency_ms": 1}
    db.save_probe_observations("Office", [row])
    db.save_probe_observations("Office", [{**row, "up": False, "observed_at": 110,
                                            "reason": "timeout", "source_ip": "127.0.0.1"}])
    saved, = db.probe_observations("switch")
    assert (saved["last_success"], saved["reason"], saved["source_ip"]) == (100, "timeout", "127.0.0.1")
