import json
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app import database as db, incident_replay
from app.config import settings
from app.main import app


START = 10_000
END = START + 3600


@pytest.fixture(autouse=True)
def replay_db(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "replay.db"))
    monkeypatch.setattr(incident_replay, "time", SimpleNamespace(time=lambda: END))
    db.init_db()


def test_replay_merges_alerts_with_deduplicated_target_changes_in_the_hour():
    db.upsert_target({"name": "Router", "type": "ping", "address": "10.0.0.1"})
    db.upsert_target({"name": "New", "type": "ping", "address": "10.0.0.2"})
    with db.get_conn() as conn:
        conn.executemany("INSERT INTO samples(target,ts,up) VALUES(?,?,?)", [
            ("Router", START - 5, 0), ("Router", START, 1),
            ("Router", START + 1, 1), ("Router", START + 2, 0), ("Router", START + 3, 0),
            ("Router", END, 1), ("Router", END + 1, 0), ("New", START + 5, 1),
        ])
        conn.executemany("INSERT INTO alerts(target,ts,kind,message,active) VALUES(?,?,?,?,?)", [
            ("Router", START - 1, "down", "Old alert", 1),
            ("Router", START + 3, "down", "Router offline", 0),
            ("Router", END + 5, "latency", "Future alert", 1),
        ])
    response = TestClient(app).get("/api/topology/replay")
    assert response.status_code == 200
    data = response.json()
    assert (data["start"], data["end"]) == (START, END)
    assert {row["name"]: row["status"] for row in data["targets"]} == {"New": "unknown", "Router": "up"}
    assert data["events"] == [
        {"type": "target", "ts": START + 2, "target": "Router", "status": "down"},
        {"type": "alert", "ts": START + 3, "target": "Router", "kind": "down", "message": "Router offline"},
        {"type": "target", "ts": START + 5, "target": "New", "status": "up"},
        {"type": "target", "ts": END, "target": "Router", "status": "up"},
    ]


def test_replay_watched_port_states_distinguish_outage_and_missing_data():
    db.upsert_target({"name": "Switch", "type": "snmp", "address": "10.0.0.1"})

    def interfaces(watched):
        return json.dumps({"interfaces": [
            {"name": "GigabitEthernet0/1", **watched},
            {"name": "Ethernet2", "oper_code": 2},
        ], "community": "placeholder"})

    with db.get_conn() as conn:
        conn.execute("INSERT INTO watched_ports(target,port,role) VALUES('Switch','gi0/1','WAN')")
        conn.executemany("INSERT INTO samples(target,ts,up,extra) VALUES('Switch',?,?,?)", [
            (START - 10, 1, interfaces({"oper_status": "up"})),
            (START + 1, 1, interfaces({"oper_code": 7})),
            (START + 2, 1, interfaces({"oper_code": 2})),
            (START + 3, 0, None),
            (START + 4, 1, "{"),
            (START + 5, 1, interfaces({"oper_code": 1})),
        ])
        conn.execute("INSERT INTO alerts(target,ts,kind,message) VALUES(?,?,?,?)",
                     ("Switch", START + 1.5, "port:gi0/1:link", "WAN link down"))
    data = incident_replay.last_hour()
    assert data["targets"] == [{"name": "Switch", "address": "10.0.0.1", "status": "up",
                                "ports": [{"key": "gi0/1", "role": "WAN", "status": "up"}]}]
    assert [(event["ts"], event["port"], event["status"]) for event in data["events"] if event["type"] == "port"] == [
        (START + 1, "gi0/1", "down"), (START + 3, "gi0/1", "unknown"), (START + 5, "gi0/1", "up"),
    ]
    assert [event["kind"] for event in data["events"] if event["type"] == "alert"] == ["port:gi0/1:link"]
    assert "placeholder" not in json.dumps(data)


def test_replay_reconstructs_pauses_without_using_current_target_state():
    db.upsert_target({"name": "Router", "type": "ping", "address": "10.0.0.1"})
    with db.get_conn() as conn:
        conn.executemany("INSERT INTO monitoring_pauses(target,ts) VALUES('Router',?)",
                         [(START - 1,), (START + 2,)])
        conn.executemany("INSERT INTO samples(target,ts,up) VALUES('Router',?,1)",
                         [(START - 2,), (START + 1,)])
    data = incident_replay.last_hour()
    assert data["targets"][0]["status"] == "paused"
    assert [(event["ts"], event["status"]) for event in data["events"]] == [
        (START + 1, "up"), (START + 2, "paused"),
    ]


def test_replay_empty_database():
    assert incident_replay.last_hour() == {"start": START, "end": END, "targets": [], "events": []}
