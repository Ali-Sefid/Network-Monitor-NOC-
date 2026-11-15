"""Sweep history: a finished run is archived with its settings and its hosts."""
import asyncio
import threading

import pytest

from app import database as db, discovery
from app.config import settings


@pytest.fixture()
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "history.db"))
    db.init_db()
    discovery._state = None
    discovery._task = None
    discovery._cancel = None
    yield
    discovery._state = None
    discovery._task = None
    discovery._cancel = None


@pytest.fixture()
def client(temp_db):
    from fastapi.testclient import TestClient

    from app.main import app
    return TestClient(app)  # no context manager: keep the collector stopped


def archive_run(cidr="192.168.200.0/24", total=254, scanned=254, found=2,
                status="done", concurrency=24, timeout=1, hosts=None, error=None):
    scan_id = db.create_scan(cidr, total, concurrency, timeout)
    db.finish_scan(scan_id, status, scanned, found,
                   hosts=hosts if hosts is not None else [], error=error)
    return scan_id


# --- storing a run -----------------------------------------------------------

def test_a_finished_sweep_keeps_its_settings(temp_db):
    scan_id = archive_run(concurrency=48, timeout=3)
    row = db.get_scan(scan_id)
    assert row["cidr"] == "192.168.200.0/24"
    assert row["status"] == "done" and row["concurrency"] == 48 and row["timeout"] == 3
    assert row["finished_at"] >= row["started_at"]


def test_the_archive_freezes_the_hosts_it_saw(temp_db):
    hosts = [{"ip": "192.168.200.10", "hostname": "pc.lan", "latency_ms": 2.5}]
    scan_id = archive_run(found=1, hosts=hosts)
    # A later sweep overwrites the live results table; history must not change.
    db.upsert_discovered_host("192.168.200.10", "renamed", 9.0, scan_id + 1)
    db.clear_discovered_hosts()
    assert db.get_scan(scan_id)["hosts"] == hosts
    assert db.get_scan(scan_id)["host_count"] == 1


def test_the_list_omits_the_host_payload_but_counts_it(temp_db):
    archive_run(found=2, hosts=[{"ip": "10.0.0.1"}, {"ip": "10.0.0.2"}])
    row = db.list_scans()[0]
    assert "hosts" not in row and row["host_count"] == 2


def test_history_is_newest_first_and_limited(temp_db):
    ids = [archive_run(cidr=f"10.0.{i}.0/24") for i in range(5)]
    assert [r["id"] for r in db.list_scans()] == list(reversed(ids))
    assert [r["id"] for r in db.list_scans(2)] == ids[-2:][::-1]
    assert db.count_scans() == 5


def test_an_error_is_archived_with_the_run(temp_db):
    scan_id = archive_run(status="error", scanned=3, found=0, error="7 probe(s) failed: boom")
    assert db.get_scan(scan_id)["error"] == "7 probe(s) failed: boom"


def test_old_runs_are_pruned_so_the_archive_cannot_grow_forever(temp_db):
    for i in range(db.SCAN_HISTORY_LIMIT + 12):
        db.create_scan(f"10.{i // 250}.{i % 250}.0/24", 254)
    assert db.count_scans() == db.SCAN_HISTORY_LIMIT
    assert db.list_scans(1)[0]["cidr"] == "10.0.211.0/24"


def test_a_legacy_database_gains_the_new_columns(tmp_path, monkeypatch):
    import sqlite3

    path = tmp_path / "legacy.db"
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE scans (id INTEGER PRIMARY KEY AUTOINCREMENT, cidr TEXT NOT NULL, "
                     "status TEXT NOT NULL, total INTEGER NOT NULL, scanned INTEGER NOT NULL DEFAULT 0, "
                     "found INTEGER NOT NULL DEFAULT 0, started_at REAL NOT NULL, finished_at REAL)")
        conn.execute("INSERT INTO scans(cidr, status, total, scanned, found, started_at, finished_at) "
                     "VALUES('10.0.0.0/24', 'done', 254, 254, 1, 100.0, 130.0)")
    monkeypatch.setattr(settings, "db_path", str(path))
    db.init_db()
    row = db.list_scans()[0]
    assert row["concurrency"] == 24 and row["timeout"] == 1 and row["host_count"] == 0
    assert db.get_scan(row["id"])["hosts"] == []


def test_a_corrupt_host_payload_does_not_break_the_archive(temp_db):
    scan_id = archive_run()
    with db.get_conn() as conn:
        conn.execute("UPDATE scans SET hosts_json=? WHERE id=?", ("{not json", scan_id))
    assert db.get_scan(scan_id)["hosts"] == []
    assert db.list_scans()[0]["host_count"] == 0


# --- deleting and undoing ----------------------------------------------------

def test_delete_hands_the_run_back_and_restore_puts_it_back(temp_db):
    scan_id = archive_run(found=1, hosts=[{"ip": "10.0.0.1", "hostname": "gw", "latency_ms": 1.0}])
    before = db.get_scan(scan_id)
    removed = db.delete_scan(scan_id)
    assert removed == before
    assert db.get_scan(scan_id) is None
    assert db.restore_scans([removed]) == 1
    assert db.get_scan(scan_id) == before


def test_restore_keeps_the_original_id_so_host_links_still_resolve(temp_db):
    scan_id = archive_run()
    db.upsert_discovered_host("10.0.0.1", "gw", 1.0, scan_id)
    removed = db.delete_scan(scan_id)
    db.restore_scans([removed])
    assert db.list_discovered_hosts()[0]["scan_id"] == scan_id
    assert db.get_scan(scan_id) is not None


def test_deleting_a_missing_run_is_a_no_op(temp_db):
    assert db.delete_scan(4242) is None


def test_restore_skips_rubbish_and_never_duplicates(temp_db):
    scan_id = archive_run()
    snapshot = db.clear_scans()
    assert db.restore_scans(snapshot) == 1
    assert db.restore_scans(snapshot + [{"cidr": "10.0.0.0/24"}, {}, {"id": "x", "started_at": 1}]) == 0
    assert db.count_scans() == 1 and db.get_scan(scan_id) is not None


def test_clearing_the_archive_leaves_the_live_results_alone(temp_db):
    scan_id = archive_run()
    db.upsert_discovered_host("10.0.0.1", "gw", 1.0, scan_id)
    db.clear_scans()
    assert db.list_scans() == []
    assert len(db.list_discovered_hosts()) == 1


def test_an_in_flight_sweep_is_not_archived_yet(temp_db):
    running = db.create_scan("10.0.0.0/24", 254)
    archive_run(cidr="10.0.1.0/24")
    snapshot = db.clear_scans()
    assert len(snapshot) == 1
    assert [r["id"] for r in db.list_scans()] == [running]


# --- the sweep writes its own archive entry ----------------------------------

def test_a_real_sweep_archives_its_hosts_and_settings(temp_db, monkeypatch):
    replies = {"10.0.0.1": 1.5, "10.0.0.3": 4.0}
    monkeypatch.setattr(discovery, "ping_host",
                        lambda ip, timeout=1: (ip in replies, replies.get(ip)))
    monkeypatch.setattr(discovery, "_reverse_dns", lambda ip: f"host-{ip.split('.')[-1]}.lan")

    async def go():
        await discovery.start_scan("10.0.0.0/29", concurrency=4, timeout=2)
        await discovery._task

    asyncio.run(go())
    assert discovery._state["status"] == "done"
    row = db.get_scan(discovery._state["id"])
    assert row["concurrency"] == 4 and row["timeout"] == 2 and row["found"] == 2
    assert [h["ip"] for h in row["hosts"]] == ["10.0.0.1", "10.0.0.3"]
    assert row["hosts"][0]["hostname"] == "host-1.lan"
    assert row["hosts"][0]["latency_ms"] == 1.5
    assert row["error"] is None


def test_a_cancelled_sweep_still_archives_what_it_found(temp_db, monkeypatch):
    gate = threading.Event()

    def ping(ip, timeout=1):
        if ip != "10.0.0.1":
            gate.wait(2)
        return (ip == "10.0.0.1", 1.0 if ip == "10.0.0.1" else None)

    monkeypatch.setattr(discovery, "ping_host", ping)
    monkeypatch.setattr(discovery, "_reverse_dns", lambda ip: None)

    async def go():
        await discovery.start_scan("10.0.0.0/24", concurrency=1)
        await asyncio.sleep(0.05)
        discovery.cancel()
        gate.set()
        await discovery._task

    asyncio.run(go())
    row = db.get_scan(discovery._state["id"])
    assert row["status"] == "cancelled"
    assert row["found"] == 1 and [h["ip"] for h in row["hosts"]] == ["10.0.0.1"]
    assert row["finished_at"] is not None


# --- API ---------------------------------------------------------------------

def test_api_lists_and_reads_one_run(client):
    scan_id = archive_run(found=1, hosts=[{"ip": "10.0.0.1", "hostname": "gw", "latency_ms": 1.2}])
    listing = client.get("/api/discovery/scans").json()
    assert listing["total"] == 1
    assert listing["scans"][0]["id"] == scan_id and "hosts" not in listing["scans"][0]
    detail = client.get(f"/api/discovery/scans/{scan_id}").json()
    assert detail["hosts"][0]["hostname"] == "gw"
    assert client.get("/api/discovery/scans/999999").status_code == 404


def test_api_delete_and_undo_one_run(client):
    scan_id = archive_run()
    removed = client.delete(f"/api/discovery/scans/{scan_id}").json()["scan"]
    assert client.get("/api/discovery/scans").json()["total"] == 0
    assert client.post("/api/discovery/scans/restore", json={"scans": [removed]}).json() == {"restored": 1}
    assert client.get(f"/api/discovery/scans/{scan_id}").status_code == 200
    assert client.delete(f"/api/discovery/scans/{scan_id}").status_code == 200
    assert client.delete(f"/api/discovery/scans/{scan_id}").status_code == 404


def test_api_clear_and_undo_the_archive(client):
    archive_run(cidr="10.0.0.0/24")
    archive_run(cidr="10.0.1.0/24")
    snapshot = client.delete("/api/discovery/scans").json()["scans"]
    assert len(snapshot) == 2
    assert client.get("/api/discovery/scans").json()["scans"] == []
    assert client.post("/api/discovery/scans/restore", json={"scans": snapshot}).json() == {"restored": 2}
    assert client.get("/api/discovery/scans").json()["total"] == 2
    assert client.post("/api/discovery/scans/restore", json={"scans": "nope"}).status_code == 422


def test_api_refuses_to_delete_the_running_sweep(client, monkeypatch):
    scan_id = db.create_scan("10.0.0.0/24", 254)
    monkeypatch.setattr(discovery, "_state", {"id": scan_id, "status": "running"})
    r = client.delete(f"/api/discovery/scans/{scan_id}")
    assert r.status_code == 409
    assert "still running" in r.json()["detail"]
    assert client.get(f"/api/discovery/scans/{scan_id}").status_code == 200


def test_api_clamps_the_history_limit(client):
    for i in range(3):
        archive_run(cidr=f"10.0.{i}.0/24")
    assert len(client.get("/api/discovery/scans?limit=0").json()["scans"]) == 1
    assert len(client.get("/api/discovery/scans?limit=9999").json()["scans"]) == 3