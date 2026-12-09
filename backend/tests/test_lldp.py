"""Tests for LLDP neighbor discovery (pure functions + mocked job — no real SNMP)."""
import asyncio
import time

import pytest

from app import database as db
from app import lldp
from app.config import settings


@pytest.fixture()
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "lldp.db"))
    db.init_db()
    lldp._state = None
    lldp._task = None
    lldp._cancel = None
    yield
    lldp._state = None
    lldp._task = None
    lldp._cancel = None


# --- id / address / capability decoding ---

def test_decode_chassis_id_mac_text_network():
    assert lldp.decode_lldp_id(bytes.fromhex("aabbccddeeff"), 4, "chassis") == "aa:bb:cc:dd:ee:ff"
    assert lldp.decode_lldp_id(b"sw-01", 6, "chassis") == "sw-01"
    assert lldp.decode_lldp_id(b"\x01\x0a\x00\x00\x01", 5, "chassis") == "10.0.0.1"


def test_decode_port_id_mac_and_text():
    assert lldp.decode_lldp_id(bytes.fromhex("aabbccddeeff"), 3, "port") == "aa:bb:cc:dd:ee:ff"
    assert lldp.decode_lldp_id(b"eth0", 5, "port") == "eth0"
    # non-printable, non-MAC falls back to hex
    assert lldp.decode_lldp_id(b"\x00\x01\x02", None, "port") == "000102"


def test_decode_management_address():
    assert lldp.decode_management_address(b"\x0a\x00\x00\x02") == "10.0.0.2"
    assert lldp.decode_management_address(b"\x20\x01\x0d\xb8" + b"\x00" * 12) == "2001:db8::"
    assert lldp.decode_management_address(None) is None


def test_decode_capabilities_lldp_bits():
    # bit2 Bridge + bit4 Router
    assert lldp.decode_capabilities(b"\x14") == ["Bridge", "Router"]
    assert lldp.decode_capabilities(1 << 3) == ["WLAN AP"]
    assert lldp.decode_capabilities(b"") == []
    assert lldp.decode_capabilities(None) == []


# --- walk parsing / joins ---

def _walks():
    S = lldp.OID_REM_SYS_NAME
    w = {c: {} for c in (
        lldp.OID_REM_SYS_NAME, lldp.OID_REM_SYS_DESC, lldp.OID_REM_CHASSIS_ID,
        lldp.OID_REM_CHASSIS_SUBTYPE, lldp.OID_REM_PORT_ID, lldp.OID_REM_PORT_SUBTYPE,
        lldp.OID_REM_PORT_DESC, lldp.OID_REM_CAP_ENABLED)}
    a = "0.1.1"   # timeMark.localPortNum.remIndex
    b = "0.2.1"
    w[lldp.OID_REM_SYS_NAME][f"{S}.{a}"] = "core-sw-01"
    w[lldp.OID_REM_SYS_DESC][f"{lldp.OID_REM_SYS_DESC}.{a}"] = "Arista DCS-7050"
    w[lldp.OID_REM_CHASSIS_ID][f"{lldp.OID_REM_CHASSIS_ID}.{a}"] = bytes.fromhex("aabbccddeeff")
    w[lldp.OID_REM_CHASSIS_SUBTYPE][f"{lldp.OID_REM_CHASSIS_SUBTYPE}.{a}"] = 4
    w[lldp.OID_REM_PORT_ID][f"{lldp.OID_REM_PORT_ID}.{a}"] = b"Gi1/0/48"
    w[lldp.OID_REM_PORT_SUBTYPE][f"{lldp.OID_REM_PORT_SUBTYPE}.{a}"] = 5
    w[lldp.OID_REM_PORT_DESC][f"{lldp.OID_REM_PORT_DESC}.{a}"] = "GigabitEthernet1/0/48"
    w[lldp.OID_REM_CAP_ENABLED][f"{lldp.OID_REM_CAP_ENABLED}.{a}"] = b"\x14"
    # second neighbor: no portDesc (falls back to portId), no locPortDesc, no mgmt addr
    w[lldp.OID_REM_SYS_NAME][f"{S}.{b}"] = "server-01"
    w[lldp.OID_REM_CHASSIS_ID][f"{lldp.OID_REM_CHASSIS_ID}.{b}"] = b"server-01"
    w[lldp.OID_REM_CHASSIS_SUBTYPE][f"{lldp.OID_REM_CHASSIS_SUBTYPE}.{b}"] = 6
    w[lldp.OID_REM_PORT_ID][f"{lldp.OID_REM_PORT_ID}.{b}"] = b"eth0"
    w[lldp.OID_REM_PORT_SUBTYPE][f"{lldp.OID_REM_PORT_SUBTYPE}.{b}"] = 5
    w[lldp.OID_REM_CAP_ENABLED][f"{lldp.OID_REM_CAP_ENABLED}.{b}"] = b"\x80"  # Station
    return w


def test_parse_walk_joins_local_port_and_mgmt_ip():
    loc = {f"{lldp.OID_LOC_PORT_DESC}.1": "GigabitEthernet0/1"}
    man = {f"{lldp.OID_REM_MAN_ADDR}.0.1.1.1.4.10.0.0.2": b"\x0a\x00\x00\x02"}
    rows = lldp.parse_lldp_walk(_walks(), loc, man)
    assert [r["neighbor_device"] for r in rows] == ["core-sw-01", "server-01"]
    r1 = rows[0]
    assert r1["local_port"] == "GigabitEthernet0/1"
    assert r1["neighbor_port"] == "GigabitEthernet1/0/48"   # portDesc preferred
    assert r1["neighbor_ip"] == "10.0.0.2"
    assert r1["chassis_id"] == "aa:bb:cc:dd:ee:ff"
    assert r1["capabilities"] == ["Bridge", "Router"]
    r2 = rows[1]
    assert r2["local_port"] == "Port 2"                    # locPortDesc fallback
    assert r2["neighbor_port"] == "eth0"                   # portId fallback
    assert r2["neighbor_ip"] is None
    assert r2["capabilities"] == ["Station"]


def test_parse_walk_skips_empty_and_bad_index():
    w = _walks()
    w[lldp.OID_REM_SYS_NAME][f"{lldp.OID_REM_SYS_NAME}.0.9"] = "bad-index"   # 2 parts
    w[lldp.OID_REM_SYS_NAME][f"{lldp.OID_REM_SYS_NAME}.0.3.1"] = ""          # empty name+chassis
    rows = lldp.parse_lldp_walk(w, {}, {})
    assert [r["neighbor_device"] for r in rows] == ["core-sw-01", "server-01"]


def test_parse_walk_empty_name_falls_back_to_chassis():
    w = {c: {} for c in (lldp.OID_REM_SYS_NAME, lldp.OID_REM_CHASSIS_ID, lldp.OID_REM_CHASSIS_SUBTYPE)}
    s = "0.1.1"
    w[lldp.OID_REM_SYS_NAME][f"{lldp.OID_REM_SYS_NAME}.{s}"] = ""
    w[lldp.OID_REM_CHASSIS_ID][f"{lldp.OID_REM_CHASSIS_ID}.{s}"] = b"anon-box"
    w[lldp.OID_REM_CHASSIS_SUBTYPE][f"{lldp.OID_REM_CHASSIS_SUBTYPE}.{s}"] = 6
    rows = lldp.parse_lldp_walk(w, {}, {})
    assert rows[0]["neighbor_device"] == "anon-box"


def test_parse_walk_keeps_neighbors_that_send_no_sys_name():
    """A row without lldpRemSysName is still a neighbor: some APs and phones answer the
    remote table with only a chassis id, or only a management address."""
    w = _walks()
    w[lldp.OID_REM_CHASSIS_ID][f"{lldp.OID_REM_CHASSIS_ID}.0.3.1"] = b"ap-07"
    w[lldp.OID_REM_CHASSIS_SUBTYPE][f"{lldp.OID_REM_CHASSIS_SUBTYPE}.0.3.1"] = 6
    man = {f"{lldp.OID_REM_MAN_ADDR}.0.4.1.1.4.10.0.0.9": b"\x0a\x00\x00\x09"}
    rows = lldp.parse_lldp_walk(w, {}, man)
    names = [r["neighbor_device"] for r in rows]
    assert "ap-07" in names
    assert "10.0.0.9" in names
    assert [r["neighbor_device"] for r in lldp.parse_lldp_walk(_walks(), {}, {})] == ["core-sw-01", "server-01"]


# --- mock mode ---

def test_mock_results_deterministic_and_shaped():
    a = lldp.mock_neighbors("10.0.0.1")
    b = lldp.mock_neighbors("10.0.0.1")
    assert a == b
    assert len(a) == 6
    assert all(n["chassis_id"] and n["capabilities"] and n["neighbor_ip"] for n in a)
    assert all({"local_port", "neighbor_device", "neighbor_port"} <= set(n) for n in a)


# --- validation / concurrency ---

def test_start_rejects_bad_device(temp_db):
    for bad in ("", "not-an-ip", "10.0.0.9-10.0.0.1"):
        with pytest.raises(ValueError):
            asyncio.run(lldp.start_lldp_scan(bad, mock=True))


def test_start_caps_the_device_count(temp_db):
    with pytest.raises(ValueError, match="cap at"):
        asyncio.run(lldp.start_lldp_scan("10.0.0.0/24", mock=True))  # 254 devices


def test_public_space_needs_an_explicit_opt_in(temp_db):
    with pytest.raises(ValueError, match="not a private range"):
        asyncio.run(lldp.start_lldp_scan("8.8.8.8", mock=True))

    async def go():
        snap = await lldp.start_lldp_scan("8.8.8.8", mock=True, allow_public=True)
        await lldp._task
        return snap

    assert asyncio.run(go())["device"] == "8.8.8.8/32"


def test_concurrent_scan_rejected(temp_db):
    async def go():
        await lldp.start_lldp_scan("10.0.0.1", mock=True)
        with pytest.raises(RuntimeError):
            await lldp.start_lldp_scan("10.0.0.1", mock=True)
        await lldp._task

    asyncio.run(go())


# --- end-to-end mock job + persistence ---

def test_mock_scan_persists_neighbors(temp_db):
    async def go():
        snap = await lldp.start_lldp_scan("10.0.0.1", mock=True)
        assert snap["mode"] == "mock" and snap["status"] == "running"
        await lldp._task

    asyncio.run(go())
    assert lldp.status()["status"] == "done"
    rows = db.list_lldp_neighbors()
    assert len(rows) == 6
    assert all(isinstance(r["capabilities"], list) for r in rows)
    assert all(r["chassis_id"] and r["neighbor_ip"] for r in rows)


def test_replace_semantics_and_multi_device(temp_db):
    db.replace_lldp_neighbors("10.0.0.1", lldp.mock_neighbors("10.0.0.1"))
    db.replace_lldp_neighbors("10.0.0.1", lldp.mock_neighbors("10.0.0.1")[:2])
    assert len(db.list_lldp_neighbors("10.0.0.1")) == 2   # replaced, not accumulated
    db.replace_lldp_neighbors("10.0.0.2", lldp.mock_neighbors("10.0.0.2"))
    assert len(db.list_lldp_neighbors()) == 2 + 6
    db.clear_lldp_neighbors()
    assert db.list_lldp_neighbors() == []


def test_init_db_creates_lldp_table(tmp_path, monkeypatch):
    import sqlite3
    path = str(tmp_path / "fresh.db")
    monkeypatch.setattr(settings, "db_path", path)
    db.init_db()
    conn = sqlite3.connect(path)
    cols = [r[1] for r in conn.execute("PRAGMA table_info(lldp_neighbors)")]
    conn.close()
    assert {"device", "local_port", "neighbor_device", "neighbor_port",
            "neighbor_ip", "chassis_id", "sys_desc", "capabilities"} <= set(cols)


# --- CIDR / range queries ---

def test_range_and_cidr_query_every_device(temp_db):
    async def go(spec):
        await lldp.start_lldp_scan(spec, mock=True)
        await lldp._task
        return lldp.status()

    snap = asyncio.run(go("10.0.0.1-10.0.0.3"))
    assert snap["device"] == "10.0.0.1-10.0.0.3"
    assert snap["total"] == 3 and snap["scanned"] == 3 and snap["status"] == "done"
    assert snap["found"] == 3 * len(lldp.mock_neighbors("10.0.0.1"))
    assert {r["device"] for r in db.list_lldp_neighbors()} == {"10.0.0.1", "10.0.0.2", "10.0.0.3"}

    db.clear_lldp_neighbors()
    snap = asyncio.run(go("10.0.0.0/30"))  # network + broadcast are not hosts
    assert snap["total"] == 2 and snap["device"] == "10.0.0.0/30"
    assert {r["device"] for r in db.list_lldp_neighbors()} == {"10.0.0.1", "10.0.0.2"}


def test_one_dead_device_does_not_sink_the_range(temp_db, monkeypatch):
    real = lldp.mock_neighbors

    def flaky(device):
        if device == "10.0.0.2":
            raise OSError("agent unreachable")
        return real(device)

    monkeypatch.setattr(lldp, "mock_neighbors", flaky)

    async def go():
        await lldp.start_lldp_scan("10.0.0.1-10.0.0.3", mock=True)
        await lldp._task

    asyncio.run(go())
    snap = lldp.status()
    assert snap["status"] == "done" and snap["scanned"] == 2
    assert "10.0.0.2" in snap["error"] and "OSError" in snap["error"]
    assert {r["device"] for r in db.list_lldp_neighbors()} == {"10.0.0.1", "10.0.0.3"}


# --- cancel must land while the query is still running ---

def test_cancel_stops_a_range_query_and_keeps_what_finished(temp_db, monkeypatch):
    monkeypatch.setattr(lldp, "MOCK_DELAY", 0.02)

    async def go():
        snap = await lldp.start_lldp_scan("10.0.0.1-10.0.0.40", mock=True)
        assert snap["total"] == 40
        await asyncio.sleep(0.05)
        cancelled = await lldp.cancel()
        assert cancelled["status"] == "cancelled"  # final state now, not on the next poll
        try:
            await lldp._task
        except asyncio.CancelledError:
            pass
        return lldp.status()

    snap = asyncio.run(go())
    assert snap["status"] == "cancelled"
    assert 0 < snap["scanned"] < 40
    assert snap["finished_at"] is not None
    assert len(db.list_lldp_neighbors()) == snap["found"]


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
            return lldp.mock_neighbors(self.device)

    monkeypatch.setattr(lldp, "PysnmpLLDPClient", SlowClient)

    async def go():
        started = time.monotonic()
        await lldp.start_lldp_scan("10.0.0.1-10.0.0.4")  # real SNMP mode, faked agent
        await asyncio.sleep(0.05)
        cancelled = await lldp.cancel()
        assert cancelled["status"] == "cancelled"  # final state now, not on the next poll
        try:
            await lldp._task
        except asyncio.CancelledError:
            pass
        return lldp.status(), time.monotonic() - started

    snap, elapsed = asyncio.run(go())
    assert snap["status"] == "cancelled"
    assert snap["scanned"] == 0 and snap["found"] == 0
    assert elapsed < 1.5  # prompt, not after the walk finished
    assert db.list_lldp_neighbors() == []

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
    db.replace_lldp_neighbors(ip, lldp.mock_neighbors(ip))
    before = db.list_lldp_neighbors()

    async def run():
        await lldp.start_lldp_scan(ip)
        await lldp._task

    asyncio.run(run())
    assert lldp.status()["status"] == "error"
    assert "request timed out" in lldp.status()["error"]
    assert db.list_lldp_neighbors() == before


def test_immediate_cancel_finishes(temp_db):
    async def run():
        await lldp.start_lldp_scan("127.0.0.1-3", mock=True)
        assert (await lldp.cancel())["status"] == "cancelled"

    asyncio.run(run())
