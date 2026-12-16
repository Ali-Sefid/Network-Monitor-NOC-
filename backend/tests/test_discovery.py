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


def test_neighbor_device_list_queries_only_the_named_addresses():
    hosts, label = discovery.parse_neighbor_devices(
        "192.168.200.116, 192.168.200.253, 192.168.200.116",
        protocol="LLDP", limit=64, allow_public=False,
    )
    assert hosts == ["192.168.200.116", "192.168.200.253"]
    assert label == "192.168.200.116, 192.168.200.253"


@pytest.mark.parametrize(("spec", "error"), [
    ("10.0.0.1, 8.8.8.8", "not a private range"),
    ("10.0.0.1, 10.0.0.2/30", "full IPv4 addresses"),
    ("10.0.0.1,", "full IPv4 addresses"),
    (",".join(f"10.0.0.{i}" for i in range(1, 66)), "cap at 64"),
])
def test_neighbor_device_list_preserves_validation(spec, error):
    with pytest.raises(ValueError, match=error):
        discovery.parse_neighbor_devices(spec, protocol="CDP", limit=64, allow_public=False)


def test_parse_network_slash24():
    hosts = discovery.parse_network("192.168.1.0/24")
    assert len(hosts) == 254
    assert hosts[0] == "192.168.1.1"
    assert hosts[-1] == "192.168.1.254"


def test_parse_network_host_bits_set():
    assert discovery.parse_network("192.168.1.77/24")[0] == "192.168.1.1"


def test_parse_network_single_host():
    assert discovery.parse_network("10.0.0.5/32") == ["10.0.0.5"]


def test_compare_completed_sweeps_uses_the_probed_addresses():
    earlier = {"id": 1, "cidr": "10.0.0.0/29", "status": "done", "scanned": 6, "total": 6,
               "found": 2, "started_at": 1, "hosts": [{"ip": "10.0.0.1"}, {"ip": "10.0.0.2"}]}
    later = {**earlier, "id": 2, "cidr": "10.0.0.1-10.0.0.6", "started_at": 2,
             "hosts": [{"ip": "10.0.0.2"}, {"ip": "10.0.0.3"}]}
    assert discovery.compare_sweeps(earlier, later) == {
        "new": [{"ip": "10.0.0.3"}], "seen_again": [{"ip": "10.0.0.2"}],
        "not_seen": [{"ip": "10.0.0.1"}],
    }
    with pytest.raises(ValueError, match="complete"):
        discovery.compare_sweeps(earlier, {**later, "hosts": []})
    with pytest.raises(ValueError, match="same addresses"):
        discovery.compare_sweeps(earlier, {**later, "cidr": "10.0.0.2-10.0.0.7"})
    with pytest.raises(ValueError, match="earlier sweep"):
        discovery.compare_sweeps(later, earlier)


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


# --- start-end range specs ---------------------------------------------------

def test_parse_network_full_range_is_inclusive():
    hosts = discovery.parse_network("192.168.200.1-192.168.200.10")
    assert hosts[0] == "192.168.200.1"
    assert hosts[-1] == "192.168.200.10"
    assert len(hosts) == 10


def test_parse_network_last_octet_shorthand():
    assert discovery.parse_network("192.168.200.1-10") == \
        discovery.parse_network("192.168.200.1-192.168.200.10")


def test_parse_network_single_address_range():
    assert discovery.parse_network("10.0.0.5-5") == ["10.0.0.5"]


def test_parse_network_range_crosses_octet_boundary():
    hosts = discovery.parse_network("192.168.1.254-192.168.2.2")
    assert hosts == ["192.168.1.254", "192.168.1.255", "192.168.2.0", "192.168.2.1", "192.168.2.2"]


def test_parse_network_rejects_reversed_range():
    with pytest.raises(ValueError):
        discovery.parse_network("192.168.200.10-1")


def test_parse_network_rejects_too_large_range():
    with pytest.raises(ValueError):
        discovery.parse_network("10.0.0.0-10.0.8.0")


def test_parse_network_rejects_malformed_range_end():
    with pytest.raises(ValueError):
        discovery.parse_network("192.168.200.1-999")
    with pytest.raises(ValueError):
        discovery.parse_network("192.168.200.1-abc")


def test_spec_label_canonicalises_range_and_cidr():
    assert discovery.spec_label("192.168.200.1-10") == "192.168.200.1-192.168.200.10"
    assert discovery.spec_label("192.168.1.5/24") == "192.168.1.0/24"


def test_spec_is_private_for_ranges():
    assert discovery.spec_is_private("192.168.200.1-10") is True
    assert discovery.spec_is_private("8.8.8.8-8.8.8.10") is False
    # straddles the private/public boundary -> not wholly private
    assert discovery.spec_is_private("192.168.255.250-192.169.0.5") is False


def test_spec_contains_range():
    assert discovery.spec_contains("192.168.200.1-10", "192.168.200.1") is True
    assert discovery.spec_contains("192.168.200.1-10", "192.168.200.10") is True
    assert discovery.spec_contains("192.168.200.1-10", "192.168.200.11") is False
    assert discovery.spec_contains("192.168.200.1-10", "192.168.199.255") is False


def test_ensure_authorized_range_rejects_public_range():
    with pytest.raises(ValueError):
        discovery.ensure_authorized_range("8.8.8.8-8.8.8.10")
    discovery.ensure_authorized_range("8.8.8.8-8.8.8.10", allow_public=True)
    discovery.ensure_authorized_range("192.168.200.1-10")


def test_sweep_accepts_a_range(temp_db, monkeypatch):
    up = {"192.168.200.2", "192.168.200.4"}
    monkeypatch.setattr(discovery, "ping_host", lambda ip, timeout=1: (ip in up, 3.0 if ip in up else None))
    monkeypatch.setattr(discovery, "_reverse_dns", lambda ip: None)

    async def go():
        await discovery.start_scan("192.168.200.1-5", concurrency=4, timeout=1)
        await discovery._task

    asyncio.run(go())
    snap = discovery.status()["scan"]
    assert snap["cidr"] == "192.168.200.1-192.168.200.5"
    assert snap["total"] == 5
    assert snap["scanned"] == 5
    assert snap["found"] == 2
    assert {h["ip"] for h in db.list_discovered_hosts()} == up


def test_deep_scan_targets_stay_inside_a_range():
    from app import nmap_scan
    assert nmap_scan.resolve_targets("192.168.200.1-10", ["192.168.200.2", "192.168.200.3"]) == \
        ["192.168.200.2", "192.168.200.3"]
    with pytest.raises(ValueError):
        nmap_scan.resolve_targets("192.168.200.1-10", ["192.168.200.99"])
    assert nmap_scan.resolve_targets("192.168.200.1-3", None) == \
        ["192.168.200.1", "192.168.200.2", "192.168.200.3"]


def test_saved_range_normalises_a_range():
    from app import ranges
    r = ranges.normalize({"cidr": "192.168.200.1-10", "label": "Servers"})
    assert r["cidr"] == "192.168.200.1-192.168.200.10"
    assert r["hosts"] == 10
    assert r["private"] is True
