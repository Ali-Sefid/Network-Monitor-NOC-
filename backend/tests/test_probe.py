import time

from fastapi.testclient import TestClient
import httpx
import pytest

from app import database as db, probe
from app.config import settings
from app.main import app


def test_authenticated_location_is_independent_of_local_status(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "locations.db"))
    monkeypatch.setattr(settings, "probe_tokens", {"Office": "o" * 32, "Wi-Fi": "w" * 32})
    db.init_db()
    db.upsert_target({"name": "Router", "type": "ping", "address": "127.0.0.1"})
    now = time.time()
    row = {"target": "Router", "observed_at": now, "up": False, "latency_ms": None}
    request = {"location": "Wi-Fi", "observations": [row]}
    client = TestClient(app, base_url="https://testserver")
    url = "/api/probe-observations"
    office = {"Authorization": "Bearer " + "o" * 32}
    wifi = {"Authorization": "Bearer " + "w" * 32}
    assert client.post(url, json=request, headers=office).status_code == 401
    assert TestClient(app).post(url, json=request, headers=wifi).status_code == 403
    assert client.post(url, json=request, headers=wifi).json() == {"saved": 1}
    request["observations"] = [{**row, "observed_at": now - 5, "up": True}]
    assert client.post(url, json=request, headers=wifi).json() == {"saved": 0}
    assert client.post(url, json={**request, "observations": [{**row, "target": "Missing"}]}, headers=wifi).json() == {"saved": 0}
    readings = client.get(url, params={"target": "Router"}).json()
    assert [(row["location"], row["up"]) for row in readings] == [("Office", None), ("Wi-Fi", 0)]
    assert db.latest_monitored_samples() == []
    monkeypatch.setattr(time, "time", lambda: now + 181)
    assert client.get(url, params={"target": "Router"}).json()[1]["stale"]
    db.rename_target("Router", "Gateway")
    assert db.probe_observations("Gateway")[0]["location"] == "Wi-Fi"
    db.delete_target("Gateway")
    assert db.probe_observations("Gateway") == []


def test_probe_client_submits_only_result_fields(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "agent.db"))
    db.init_db()
    db.upsert_target({"name": "Local router", "type": "snmp", "address": "127.0.0.1", "community": "placeholder"})
    monkeypatch.setattr(probe, "collect_target", lambda target: {"up": True, "latency_ms": 12, "extra": {"internal": True}})

    def respond(request):
        import json
        body = json.loads(request.content)
        assert body["location"] == "Office"
        assert body["observations"][0]["target"] == "Router"
        assert set(body["observations"][0]) == {"up", "observed_at", "latency_ms", "target", "source_ip", "reason"}
        return httpx.Response(200, json={"saved": 1})

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        assert probe.report(client, probe._report_url("https://noc.example"), "Office", {"Router": "Local router"}) == 1
    with pytest.raises(ValueError, match="HTTPS"):
        probe._report_url("http://noc.example")
