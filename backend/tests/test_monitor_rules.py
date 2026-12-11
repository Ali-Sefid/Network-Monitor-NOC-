from fastapi.testclient import TestClient

from app import database as db, scheduler
from app.config import settings
from app.main import app


def test_port_selection_profile_and_incident_lifecycle(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "monitor.db"))
    db.init_db()
    api = TestClient(app)
    db.upsert_target({"name": "switch", "type": "snmp", "address": "127.0.0.1"})
    now = [1000]
    monkeypatch.setattr(db.time, "time", lambda: now[0])

    def sample(code, total):
        iface = dict(name="Gi0/1", index=1, oper_code=code, oper_status="up" if code == 1 else "down",
                     in_octets_64=total, speed_bps=1000)
        scheduler._persist([dict(target="switch", up=True, extra={"interfaces": [iface]})])

    sample(1, 0)
    watch = dict(device="127.0.0.1", target="switch", port="Gi0/1", enabled=True)
    assert api.put("/api/switch-ports/watch", json=watch).status_code == 204
    profile = dict(name="Uplinks", failures=2, latency=50, utilization=80, mbps=100, duration=20)
    assert api.put("/api/monitoring-profiles", json=profile).status_code == 200
    assert api.put("/api/monitoring-profiles/assignment", json=dict(profile="Uplinks", targets=["switch"])).status_code == 200
    for step in (1, 2):
        now[0] += 10
        sample(1, 1100 * step)
    assert [a["kind"] for a in db.active_alerts()] == ["port:gi0/1:in"]
    now[0] += 10
    sample(1, 2200)
    assert not db.active_alerts()
    now[0] += 10
    sample(None, 2200)
    assert not db.active_alerts()
    now[0] += 10
    sample(2, 2200)
    assert db.active_alerts()[0]["kind"] == "port:gi0/1:link"
    assert api.delete("/api/targets/switch").status_code == 204
    assert api.post("/api/targets/switch/restore").status_code == 200
    assert api.get("/api/switch-ports", params={"device":watch["device"]}).json()[0]["watched"]
    assert api.put("/api/switch-ports/watch", json={**watch,"enabled": False}).status_code == 204
    assert not db.active_alerts()


def test_typed_link_watch_can_skip_utilization(tmp_path, monkeypatch):
    from app import notifications

    monkeypatch.setattr(settings, "db_path", str(tmp_path / "monitor.db"))
    db.init_db()
    api = TestClient(app)
    sent = []
    monkeypatch.setattr(notifications, "notify", lambda *args: sent.append(args))
    db.upsert_target({"name": "Router", "type": "snmp", "address": "127.0.0.1"})

    def sample(code):
        extra = {"interfaces": [{"name": "pppoe-out1", "index": 1, "oper_code": code}]}
        scheduler._persist([{"target": "Router", "up": True, "extra": extra}])

    sample(1)
    watch = {"device": "127.0.0.1", "target": "Router", "port": "pppoe-out1", "enabled": True,
             "role": "PPPoE", "traffic_alerts": False}
    assert api.put("/api/switch-ports/watch", json={**watch, "role": "invalid"}).status_code == 422
    assert api.put("/api/switch-ports/watch", json=watch).status_code == 204
    sample(None)
    assert not db.active_alerts()
    sample(2)
    sample(2)
    alert, = db.active_alerts()
    assert "Router · PPPoE · pppoe-out1 link down" == alert["message"]
    assert len(sent) == 1
    sample(1)
    assert not db.active_alerts()
    assert sent[-1][1] == "recovery"
    row, = api.get("/api/switch-ports", params={"device": watch["device"]}).json()
    assert row["role"] == "PPPoE" and row["traffic_alerts"] is False
