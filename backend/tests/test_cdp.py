"""Tests for CDP neighbor discovery (pure parse/decode + mocked job — no real SNMP)."""
import asyncio
import time

import pytest

from app import cdp
from app import database as db
from app.config import settings


@pytest.fixture()
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "cdp.db"))
    db.init_db()
    cdp._state = None
    cdp._task = None
    cdp._cancel = None
    yield
    cdp._state = None
    cdp._task = None
    cdp._cancel = None


def _walks():
    D, P, A, T = cdp.OID_CDP_DEVICE_ID, cdp.OID_CDP_DEVICE_PORT, cdp.OID_CDP_ADDR, cdp.OID_CDP_ADDR_TYPE
    PL, V, C = cdp.OID_CDP_PLATFORM, cdp.OID_CDP_VERSION, cdp.OID_CDP_CAPABILITIES
    return {
        D: {f"{D}.1.1": "Edge-RTR-01", f"{D}.2.1": "Access-SW-02", f"{D}.3.1": "", f"{D}.9": "bad-index"},
        P: {f"{P}.1.1": "GigabitEthernet0/0", f"{P}.2.1": "Gi1/0/24"},
        A: {f"{A}.1.1": bytes([10, 0, 0, 1]), f"{A}.2.1": bytes([10, 0, 0, 2])},
        T: {f"{T}.1.1": 1, f"{T}.2.1": 1},
        PL: {f"{PL}.1.1": "Cisco ISR4451", f"{PL}.2.1": "Cisco C9300"},
        V: {f"{V}.1.1": "IOS-XE 17.3", f"{V}.2.1": "IOS-XE 17.6"},
        C: {f"{C}.1.1": bytes([0x01]), f"{C}.2.1": bytes([0x08])},
    }


def _if_descr():
    return {f"{cdp.OID_IF_DESCR}.1": "GigabitEthernet0/1", f"{cdp.OID_IF_DESCR}.2": "GigabitEthernet0/2"}


# --- address / capability decoding ---

def test_decode_address_ipv4_bytes_and_hex():
    assert cdp.decode_cdp_address(bytes([192, 168, 1, 1]), 1) == "192.168.1.1"
    assert cdp.decode_cdp_address("0xc0a80101", 1) == "192.168.1.1"
    assert cdp.decode_cdp_address("c0:a8:01:01", 1) == "192.168.1.1"


def test_decode_address_ipv6_and_passthrough():
    b = bytes.fromhex("20010db8000000000000000000000001")
    assert cdp.decode_cdp_address(b, 2) == "2001:db8::1"
    assert cdp.decode_cdp_address("10.0.0.5", 1) == "10.0.0.5"  # already dotted
    assert cdp.decode_cdp_address(None) is None


def test_decode_capabilities():
    assert cdp.decode_capabilities(bytes([0x01])) == ["Router"]
    assert cdp.decode_capabilities(bytes([0x08])) == ["Switch"]
    assert cdp.decode_capabilities(bytes([0x09])) == ["Router", "Switch"]
    assert cdp.decode_capabilities(0x80) == ["Phone"]
    assert cdp.decode_capabilities(None) == []
    assert cdp.decode_capabilities(bytes([0x00])) == []


# --- walk parsing / joining ---

def test_parse_walk_joins_columns_and_ifdescr():
    rows = cdp.parse_cdp_walk(_walks(), _if_descr())
    assert len(rows) == 2  # empty device-id and bad index skipped
    r1, r2 = rows
    assert r1["local_port"] == "GigabitEthernet0/1"
    assert r1["neighbor_device"] == "Edge-RTR-01"
    assert r1["neighbor_port"] == "GigabitEthernet0/0"
    assert r1["neighbor_ip"] == "10.0.0.1"
    assert r1["platform"] == "Cisco ISR4451"
    assert r1["capabilities"] == ["Router"]
    assert r2["local_port"] == "GigabitEthernet0/2"
    assert r2["capabilities"] == ["Switch"]


def test_parse_walk_fallback_port_and_empty():
    rows = cdp.parse_cdp_walk(_walks(), {})  # no ifDescr -> if<N> fallback
    assert rows[0]["local_port"] == "if1"
    assert cdp.parse_cdp_walk({}, {}) == []


# --- mock mode ---

def test_mock_neighbors_deterministic_and_shaped():
    a = cdp.mock_neighbors("10.0.0.1")
    b = cdp.mock_neighbors("10.0.0.1")
    assert a == b
    assert len(a) >= 3
    assert all(n["local_port"] and n["neighbor_device"] and n["capabilities"] for n in a)


# --- validation / concurrency ---

def test_start_rejects_bad_device(temp_db):
    for bad in ("", "not-an-ip", "10.0.0.9-10.0.0.1"):
        with pytest.raises(ValueError):
            asyncio.run(cdp.start_cdp_scan(bad, mock=True))


def test_start_caps_the_device_count(temp_db):
    with pytest.raises(ValueError, match="cap at"):
        asyncio.run(cdp.start_cdp_scan("10.0.0.0/24", mock=True))  # 254 devices


def test_public_space_needs_an_explicit_opt_in(temp_db):
    with pytest.raises(ValueError, match="not a private range"):
        asyncio.run(cdp.start_cdp_scan("8.8.8.8", mock=True))

    async def go():
        snap = await cdp.start_cdp_scan("8.8.8.8", mock=True, allow_public=True)
        await cdp._task
        return snap

    assert asyncio.run(go())["device"] == "8.8.8.8/32"


def test_concurrent_query_rejected(temp_db):
    async def go():
        await cdp.start_cdp_scan("10.0.0.1", mock=True)
        with pytest.raises(RuntimeError):
            await cdp.start_cdp_scan("10.0.0.2", mock=True)
        await cdp._task

    asyncio.run(go())


# --- end-to-end mock job + persistence ---

def test_mock_query_persists_neighbors(temp_db):
    async def go():
        snap = await cdp.start_cdp_scan("10.0.0.1", mock=True)
        assert snap["mode"] == "mock" and snap["status"] == "running"
        await cdp._task

    asyncio.run(go())
    assert cdp.status()["status"] == "done"
    rows = db.list_cdp_neighbors("10.0.0.1")
    assert len(rows) == len(cdp.mock_neighbors("10.0.0.1"))
    assert all(isinstance(r["capabilities"], list) for r in rows)  # JSON parsed back
    assert all(r["device"] == "10.0.0.1" for r in rows)


def test_replace_semantics_and_multi_device(temp_db):
    async def go():
        await cdp.start_cdp_scan("10.0.0.1", mock=True)
        await cdp._task
        await cdp.start_cdp_scan("10.0.0.1", mock=True)  # re-query replaces, not accumulates
        await cdp._task
        await cdp.start_cdp_scan("10.0.0.2", mock=True)
        await cdp._task

    asyncio.run(go())
    assert len(db.list_cdp_neighbors("10.0.0.1")) == len(cdp.mock_neighbors("10.0.0.1"))
    assert len(db.list_cdp_neighbors()) == 2 * len(cdp.mock_neighbors("10.0.0.1"))
    db.clear_cdp_neighbors()
    assert db.list_cdp_neighbors() == []


# --- CIDR / range queries ---

def test_range_and_cidr_query_every_device(temp_db):
    async def go(spec):
        await cdp.start_cdp_scan(spec, mock=True)
        await cdp._task
        return cdp.status()

    snap = asyncio.run(go("10.0.0.1-10.0.0.3"))
    assert snap["device"] == "10.0.0.1-10.0.0.3"
    assert snap["total"] == 3 and snap["scanned"] == 3 and snap["status"] == "done"
    per_device = len(cdp.mock_neighbors("10.0.0.1"))
    assert snap["found"] == 3 * per_device
    assert {r["device"] for r in db.list_cdp_neighbors()} == {"10.0.0.1", "10.0.0.2", "10.0.0.3"}

    db.clear_cdp_neighbors()
    snap = asyncio.run(go("10.0.0.0/30"))  # network + broadcast are not hosts
    assert snap["total"] == 2 and snap["device"] == "10.0.0.0/30"
    assert {r["device"] for r in db.list_cdp_neighbors()} == {"10.0.0.1", "10.0.0.2"}


def test_one_dead_device_does_not_sink_the_range(temp_db, monkeypatch):
    real = cdp.mock_neighbors

    def flaky(device):
        if device == "10.0.0.2":
            raise OSError("agent unreachable")
        return real(device)

    monkeypatch.setattr(cdp, "mock_neighbors", flaky)

    async def go():
        await cdp.start_cdp_scan("10.0.0.1-10.0.0.3", mock=True)
        await cdp._task

    asyncio.run(go())
    snap = cdp.status()
    assert snap["status"] == "done" and snap["scanned"] == 2
    assert "10.0.0.2" in snap["error"] and "OSError" in snap["error"]
    assert {r["device"] for r in db.list_cdp_neighbors()} == {"10.0.0.1", "10.0.0.3"}


# --- cancel must land while the query is still running ---

def test_cancel_stops_a_range_query_and_keeps_what_finished(temp_db, monkeypatch):
    monkeypatch.setattr(cdp, "MOCK_DELAY", 0.02)

    async def go():
        snap = await cdp.start_cdp_scan("10.0.0.1-10.0.0.40", mock=True)
        assert snap["total"] == 40
        await asyncio.sleep(0.05)
        cancelled = await cdp.cancel()
        assert cancelled["status"] == "cancelled"  # final state now, not on the next poll
        try:
            await cdp._task
        except asyncio.CancelledError:
            pass
        return cdp.status()

    snap = asyncio.run(go())
    assert snap["status"] == "cancelled"
    assert 0 < snap["scanned"] < 40
    assert snap["finished_at"] is not None
    assert len(db.list_cdp_neighbors()) == snap["found"]


def test_cancel_interrupts_an_in_flight_snmp_walk(temp_db, monkeypatch):
    """The regression: Cancel used to be noticed only after the whole walk returned."""
    class SlowClient:
        def __init__(self, device, community, port, timeout, should_cancel):
            self.device = device
            self.should_cancel = should_cancel

        async def neighbors_async(self):
            for _ in range(200):  # ~4s of walking, far longer than the test waits
                if self.should_cancel():
                    return []
                await asyncio.sleep(0.02)
            return cdp.mock_neighbors(self.device)

    monkeypatch.setattr(cdp, "PysnmpCDPClient", SlowClient)

    async def go():
        started = time.monotonic()
        await cdp.start_cdp_scan("10.0.0.1-10.0.0.4")  # real SNMP mode, faked agent
        await asyncio.sleep(0.05)
        cancelled = await cdp.cancel()
        assert cancelled["status"] == "cancelled"  # final state now, not on the next poll
        try:
            await cdp._task
        except asyncio.CancelledError:
            pass
        return cdp.status(), time.monotonic() - started

    snap, elapsed = asyncio.run(go())
    assert snap["status"] == "cancelled"
    assert snap["scanned"] == 0 and snap["found"] == 0
    assert elapsed < 1.5  # prompt, not after the walk finished
    assert db.list_cdp_neighbors() == []


def test_init_db_creates_cdp_table(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "fresh.db"))
    db.init_db()
    with db.get_conn() as c:
        tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert "cdp_neighbors" in tables

def test_timeout_preserves_previous_neighbors(temp_db, monkeypatch):
    from pysnmp.hlapi.v3arch import asyncio as snmp

    async def timeout(*args, **options):
        assert options == {"lexicographicMode": False, "lookupMib": False}
        yield "request timed out", 0, 0, ()

    async def transport(*args, **kwargs):
        return object()

    monkeypatch.setattr(snmp, "walk_cmd", timeout)
    monkeypatch.setattr(snmp.UdpTransportTarget, "create", transport)
    ip = "127.0.0.1"
    db.replace_cdp_neighbors(ip, cdp.mock_neighbors(ip))
    before = db.list_cdp_neighbors()

    async def run():
        await cdp.start_cdp_scan(ip)
        await cdp._task

    asyncio.run(run())
    assert cdp.status()["status"] == "error"
    assert "request timed out" in cdp.status()["error"]
    assert db.list_cdp_neighbors() == before


def test_immediate_cancel_finishes(temp_db):
    async def run():
        await cdp.start_cdp_scan("127.0.0.1-3", mock=True)
        assert (await cdp.cancel())["status"] == "cancelled"

    asyncio.run(run())
