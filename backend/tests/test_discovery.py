"""Tests for subnet discovery (mocked ping/DNS — no real network)."""
import asyncio
import threading

import pytest

from app import database as db
from app import discovery
from app.config import settings


@pytest.fixture()
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "disc.db"))
    db.init_db()
    discovery._state = None
    discovery._task = None
    discovery._cancel = None
    yield
    discovery._state = None
    discovery._task = None
    discovery._cancel = None


def test_parse_network_slash24():
    hosts = discovery.parse_network("192.168.1.0/24")
    assert len(hosts) == 254
    assert hosts[0] == "192.168.1.1"
    assert hosts[-1] == "192.168.1.254"


def test_parse_network_host_bits_set():
    assert discovery.parse_network("192.168.1.77/24")[0] == "192.168.1.1"


def test_parse_network_single_host():
    assert discovery.parse_network("10.0.0.5/32") == ["10.0.0.5"]


def test_parse_network_point_to_point():
    assert discovery.parse_network("10.0.0.0/31") == ["10.0.0.0", "10.0.0.1"]


def test_parse_network_rejects_garbage():
    with pytest.raises(ValueError):
        discovery.parse_network("not-a-cidr")


def test_parse_network_rejects_empty():
    with pytest.raises(ValueError):
        discovery.parse_network("   ")


def test_parse_network_rejects_ipv6():
    with pytest.raises(ValueError):
        discovery.parse_network("2001:db8::/64")


def test_parse_network_rejects_too_large():
    with pytest.raises(ValueError):
        discovery.parse_network("10.0.0.0/16")


def test_sweep_finds_only_responding_hosts(temp_db, monkeypatch):
    up = {"192.168.1.1", "192.168.1.5"}
    monkeypatch.setattr(discovery, "ping_host", lambda ip, timeout=1: (ip in up, 4.0 if ip in up else None))
    monkeypatch.setattr(discovery, "_reverse_dns", lambda ip: f"box-{ip.split('.')[-1]}.lan" if ip in up else None)

    async def go():
        await discovery.start_scan("192.168.1.0/28", concurrency=4, timeout=1)
        await discovery._task

    asyncio.run(go())
    hosts = db.list_discovered_hosts()
    assert {h["ip"] for h in hosts} == up
    assert all(h["hostname"].startswith("box-") for h in hosts)
    snap = discovery.status()
    assert snap["scan"]["status"] == "done"
    assert snap["scan"]["found"] == 2
    assert snap["scan"]["scanned"] == 14


def test_sweep_marks_monitored_hosts(temp_db, monkeypatch):
    monkeypatch.setattr(discovery, "ping_host", lambda ip, timeout=1: (ip == "192.168.1.1", 2.0))
    monkeypatch.setattr(discovery, "_reverse_dns", lambda ip: None)
    db.upsert_target({"name": "router", "type": "ping", "address": "192.168.1.1"})

    async def go():
        await discovery.start_scan("192.168.1.0/29", concurrency=4, timeout=1)
        await discovery._task

    asyncio.run(go())
    hosts = discovery.status()["hosts"]
    assert len(hosts) == 1
    assert hosts[0]["monitored"] is True


def test_cancel_stops_sweep(temp_db, monkeypatch):
    gate = threading.Event()

    def slow_ping(ip, timeout=1):
        gate.wait(2)
        return (False, None)

    monkeypatch.setattr(discovery, "ping_host", slow_ping)

    async def go():
        await discovery.start_scan("192.168.1.0/29", concurrency=2, timeout=1)
        await asyncio.sleep(0.05)
        discovery.cancel()
        gate.set()
        await discovery._task

    asyncio.run(go())
    assert discovery.status()["scan"]["status"] == "cancelled"


def test_start_scan_rejects_bad_cidr(temp_db):
    with pytest.raises(ValueError):
        asyncio.run(discovery.start_scan("nope"))


def test_clear_and_delete_hosts(temp_db):
    db.upsert_discovered_host("10.0.0.1", "a.lan", 1.0, 1)
    db.upsert_discovered_host("10.0.0.2", None, 2.0, 1)
    assert len(db.list_discovered_hosts()) == 2
    discovery.delete_host("10.0.0.1")
    assert [h["ip"] for h in db.list_discovered_hosts()] == ["10.0.0.2"]
    discovery.clear_hosts()
    assert db.list_discovered_hosts() == []


def test_upsert_host_updates_last_seen(temp_db):
    db.upsert_discovered_host("10.0.0.9", "old.lan", 9.0, 1)
    db.upsert_discovered_host("10.0.0.9", "new.lan", 3.0, 2)
    rows = db.list_discovered_hosts()
    assert len(rows) == 1
    assert rows[0]["hostname"] == "new.lan"
    assert rows[0]["latency_ms"] == 3.0