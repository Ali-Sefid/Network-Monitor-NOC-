import shutil
import sqlite3
from contextlib import closing

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app import database as db
from app.config import settings
from app.workspace_backup import WorkspaceBackups, router


ORIGIN = "http://localhost:3000"
URL = "/api/workspace-backups"


def client_for(workspace, *, address="127.0.0.1", origin=ORIGIN):
    app = FastAPI()
    app.include_router(router)
    app.state.workspace_backups = workspace
    return TestClient(app, base_url="http://localhost:8000", client=(address, 12345),
                      headers={"Origin": origin})


def test_transfer_keeps_original_and_carries_discover_and_topology(tmp_path, monkeypatch):
    source_db = tmp_path / "source.db"
    monkeypatch.setattr(settings, "db_path", str(source_db))
    db.init_db()
    db.upsert_target({"name": "Office", "type": "ping", "address": "127.0.0.2"})
    graph = {"nodes": [{"id": "office", "x": 20, "y": 45}], "links": []}
    db.set_topology_graph(graph)
    with db.get_conn() as conn:
        conn.execute("INSERT INTO scans(cidr,status,total,started_at) VALUES(?,?,?,?)",
                     ("127.0.0.2/32", "complete", 1, 100))
        conn.execute("INSERT INTO discovered_hosts(ip,first_seen,last_seen) VALUES(?,?,?)",
                     ("127.0.0.2", 100, 100))

    source = WorkspaceBackups(source_db)
    saved = client_for(source).post(URL)
    assert saved.status_code == 201
    filename = saved.json()["filename"]
    assert filename in saved.json()["backups"]

    destination_db = tmp_path / "destination.db"
    monkeypatch.setattr(settings, "db_path", str(destination_db))
    db.init_db()
    db.upsert_target({"name": "Keep me", "type": "ping", "address": "127.0.0.3"})
    destination = WorkspaceBackups(destination_db)
    client = client_for(destination)
    assert client.get(URL).json()["backups"] == []
    shutil.copy2(source.inbox / filename, destination.inbox / filename)
    response = client.post(URL + "/restore", json={"filename": filename})
    assert response.status_code == 200 and response.json()["restart_required"]
    assert destination.active == destination_db
    assert db.get_target("Keep me") is not None

    restarted = WorkspaceBackups(destination_db)
    assert restarted.active != destination_db
    assert client_for(restarted).get(URL).json()["restored_workspace"]
    monkeypatch.setattr(settings, "db_path", str(restarted.active))
    assert db.get_target("Office") is not None
    assert db.get_topology_graph() == graph
    with db.get_conn() as conn:
        assert conn.execute("SELECT status FROM scans").fetchone()[0] == "complete"
        assert conn.execute("SELECT ip FROM discovered_hosts").fetchone()[0] == "127.0.0.2"

    result = client_for(restarted).post(URL + "/original")
    assert result.status_code == 200 and result.json()["restart_required"]
    assert WorkspaceBackups(destination_db).active == destination_db
    with closing(sqlite3.connect(destination_db)) as conn:
        assert conn.execute("SELECT name FROM targets").fetchall() == [("Keep me",)]


def test_restore_rejects_nonlocal_paths_and_invalid_files(tmp_path):
    workspace = WorkspaceBackups(tmp_path / "original.db")
    assert client_for(workspace, address="192.0.2.10").get(URL).status_code == 403
    assert client_for(workspace, origin="https://example.test").post(URL).status_code == 403
    client = client_for(workspace)
    assert client.get(URL).status_code == 200
    (workspace.inbox / "invalid.db").write_bytes(b"not a database")
    for name in ("../outside.db", "..\\outside.db", "invalid.db", "missing.db"):
        assert client.post(URL + "/restore", json={"filename": name}).status_code in {409, 422}
    assert not workspace.selection.exists()
    assert not list(workspace.restored.glob("*.db"))
