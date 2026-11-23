"""Tests for nmap deep-scan discovery (pure functions + mocked job — no real nmap)."""
import asyncio

import pytest

from app import database as db
from app import nmap_scan
from app.config import settings


SAMPLE_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sT -T2 --top-ports 100 -oX - 192.168.1.0/24">
  <host>
    <status state="up" reason="conn-refused"/>
    <address addr="192.168.1.1" addrtype="ipv4"/>
    <hostnames><hostname name="router.lan" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.2p1"/></port>
      <port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx"/></port>
      <port protocol="tcp" portid="23"><state state="closed"/><service name="telnet"/></port>
    </ports>
    <os><osmatch name="Linux 5.4" accuracy="98"/></os>
  </host>
  <host>
    <status state="down"/>
    <address addr="192.168.1.2" addrtype="ipv4"/>
  </host>
  <host>
    <status state="up"/>
    <address addr="192.168.1.3" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>
    </ports>
  </host>
</nmaprun>
"""


@pytest.fixture()
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "nmap.db"))
    db.init_db()
    nmap_scan._state = None
    nmap_scan._task = None
    nmap_scan._cancel = None
    yield
    nmap_scan._state = None
    nmap_scan._task = None
    nmap_scan._cancel = None


@pytest.fixture(autouse=True)
def _reset_availability_cache():
    nmap_scan._availability_cache = None
    yield
    nmap_scan._availability_cache = None


# --- safe command building ---

def test_command_safe_defaults():
    cmd = nmap_scan.build_command("nmap", "192.168.1.0/24")
    assert "-sT" in cmd                       # unprivileged connect scan
    assert "-T3" in cmd                       # nmap "normal"; -T2 measured ~8x slower
    assert cmd[cmd.index("--top-ports") + 1] == "100"
    assert "-oX" in cmd and "-" in cmd        # XML to stdout
    assert "-sV" in cmd and "--version-light" in cmd
    assert cmd[cmd.index("--host-timeout") + 1] == "60s"
    # never aggressive
    assert "-sC" not in cmd and "-A" not in cmd and "--script" not in cmd
    assert "-Pn" not in cmd                   # a whole range still needs host discovery
    assert cmd[-1] == "192.168.1.0/24"


def test_command_clamps_top_ports_and_timing():
    cmd = nmap_scan.build_command("nmap", "10.0.0.0/24", top_ports=99999, timing=9)
    assert cmd[cmd.index("--top-ports") + 1] == str(nmap_scan.MAX_TOP_PORTS)
    assert f"-T{nmap_scan.MAX_TIMING}" in cmd  # capped, never -T4/-T5
    low = nmap_scan.build_command("nmap", "10.0.0.0/24", top_ports=0, timing=-1)
    assert low[low.index("--top-ports") + 1] == "1"
    assert "-T0" in low


def test_command_os_detection_opt_in():
    assert "-O" not in nmap_scan.build_command("nmap", "10.0.0.0/24")
    cmd = nmap_scan.build_command("nmap", "10.0.0.0/24", os_detection=True)
    assert "-O" in cmd and "--osscan-limit" in cmd


def test_command_service_detection_can_be_disabled():
    cmd = nmap_scan.build_command("nmap", "10.0.0.0/24", service_detection=False)
    assert "-sV" not in cmd


# --- XML parsing ---

def test_parse_xml_hosts_ports_services_os():
    hosts = nmap_scan.parse_nmap_xml(SAMPLE_XML)
    assert [h["ip"] for h in hosts] == ["192.168.1.1", "192.168.1.3"]  # down host skipped
    h1 = hosts[0]
    assert h1["hostname"] == "router.lan"
    assert h1["os"] == "Linux 5.4"
    assert [p["port"] for p in h1["ports"]] == [22, 80]  # closed port 23 skipped
    assert h1["ports"][0]["service"] == "ssh"
    assert h1["ports"][0]["product"] == "OpenSSH"
    assert h1["ports"][0]["version"] == "8.2p1"
    h3 = hosts[1]
    assert h3["hostname"] is None and h3["os"] is None
    assert [p["port"] for p in h3["ports"]] == [443]


def test_parse_xml_empty_and_invalid():
    assert nmap_scan.parse_nmap_xml("") == []
    assert nmap_scan.parse_nmap_xml("<not-xml") == []
    assert nmap_scan.parse_nmap_xml("<nmaprun></nmaprun>") == []


def test_parse_xml_host_without_ports():
    xml = ('<nmaprun><host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/>'
           "</host></nmaprun>")
    hosts = nmap_scan.parse_nmap_xml(xml)
    assert hosts == [{"ip": "10.0.0.1", "hostname": None, "ports": [], "os": None}]


# --- mock mode ---

def test_mock_results_deterministic_and_shaped():
    a = nmap_scan.mock_results("192.168.1.0/30")
    b = nmap_scan.mock_results("192.168.1.0/30")
    assert a == b
    assert len(a) == 2
    assert all(h["ports"] and h["os"] for h in a)
    assert all({"port", "protocol", "service"} <= set(p) for h in a for p in h["ports"])


# --- availability / fallback ---

def test_find_nmap_uses_path(monkeypatch):
    monkeypatch.setattr(nmap_scan.shutil, "which", lambda name: "/usr/bin/nmap")
    assert nmap_scan.find_nmap() == "/usr/bin/nmap"
    assert nmap_scan.nmap_available() is True


def test_find_nmap_absent(monkeypatch):
    monkeypatch.setattr(nmap_scan.shutil, "which", lambda name: None)
    monkeypatch.setattr(nmap_scan, "_IS_WINDOWS", False)
    assert nmap_scan.find_nmap() is None
    assert nmap_scan.nmap_available() is False


def test_start_rejects_bad_cidr(temp_db):
    with pytest.raises(ValueError):
        asyncio.run(nmap_scan.start_deep_scan("not-a-cidr", mock=True))


def test_start_raises_when_nmap_absent(temp_db, monkeypatch):
    monkeypatch.setattr(nmap_scan, "find_nmap", lambda: None)
    with pytest.raises(nmap_scan.NmapUnavailableError):
        asyncio.run(nmap_scan.start_deep_scan("192.168.1.0/24", mock=False))


def test_concurrent_scan_rejected(temp_db, monkeypatch):
    monkeypatch.setattr(nmap_scan, "find_nmap", lambda: None)

    async def go():
        await nmap_scan.start_deep_scan("192.168.1.0/30", mock=True)
        with pytest.raises(RuntimeError):
            await nmap_scan.start_deep_scan("192.168.1.0/30", mock=True)
        await nmap_scan._task

    asyncio.run(go())


# --- end-to-end mock job + persistence ---

def test_mock_scan_persists_enrichment(temp_db):
    async def go():
        snap = await nmap_scan.start_deep_scan("192.168.1.0/30", mock=True)
        assert snap["mode"] == "mock" and snap["status"] == "running"
        await nmap_scan._task

    asyncio.run(go())
    assert nmap_scan.status()["status"] == "done"
    hosts = db.list_discovered_hosts()
    assert len(hosts) == 2
    assert all(h["open_ports"] and h["os_guess"] and h["deep_scanned_at"] for h in hosts)
    assert all(isinstance(h["open_ports"], list) for h in hosts)  # JSON parsed back


def test_deep_scan_preserves_ping_latency(temp_db):
    db.upsert_discovered_host("192.168.1.1", "box.lan", 3.5, 1)
    db.upsert_deep_scan("192.168.1.1", None, [{"port": 22, "protocol": "tcp", "service": "ssh"}], "Linux")
    row = db.list_discovered_hosts()[0]
    assert row["latency_ms"] == 3.5          # ping latency untouched
    assert row["hostname"] == "box.lan"      # prior reverse-DNS name kept (nmap had none)
    assert row["os_guess"] == "Linux"
    # a later ping sweep must not clobber the deep-scan enrichment
    db.upsert_discovered_host("192.168.1.1", "box.lan", 4.0, 2)
    row = db.list_discovered_hosts()[0]
    assert row["os_guess"] == "Linux" and row["open_ports"][0]["port"] == 22


def test_migration_adds_columns_to_old_db(tmp_path, monkeypatch):
    import sqlite3
    path = str(tmp_path / "old.db")
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE discovered_hosts (ip TEXT PRIMARY KEY, hostname TEXT, "
                 "latency_ms REAL, scan_id INTEGER, first_seen REAL NOT NULL, last_seen REAL NOT NULL)")
    conn.commit()
    conn.close()
    monkeypatch.setattr(settings, "db_path", path)
    db.init_db()
    with db.get_conn() as c:
        cols = [r[1] for r in c.execute("PRAGMA table_info(discovered_hosts)")]
    assert {"open_ports", "os_guess", "deep_scanned_at"} <= set(cols)


# --- batching: the fix for "nmap timed out after 240s" -----------------------
#
# Measured on a real LAN: one host at -T2 with -sV took 97 s, so a /24 could
# never finish inside the old fixed 240 s budget. Worse, nmap buffers <host>
# blocks until a host group completes — a killed scan leaves only <hosthint>
# entries, so nothing could be salvaged. Batching + per-batch persistence fixes
# both: the budget scales to the work, and a timeout loses at most one batch.

def _xml_for(ips):
    hosts = "".join(
        f'<host><status state="up"/><address addr="{ip}" addrtype="ipv4"/>'
        f'<ports><port protocol="tcp" portid="22"><state state="open"/>'
        f'<service name="ssh"/></port></ports></host>'
        for ip in ips)
    return f"<nmaprun>{hosts}</nmaprun>"


def _fake_nmap(monkeypatch):
    monkeypatch.setattr(nmap_scan, "find_nmap", lambda: "/usr/bin/nmap")


def _ips(n, start=1):
    return [f"192.168.1.{i}" for i in range(start, start + n)]


def test_command_host_list_skips_discovery():
    cmd = nmap_scan.build_command("nmap", "192.168.1.0/24",
                                  targets_file="/tmp/hosts.txt", skip_discovery=True)
    assert cmd[cmd.index("-iL") + 1] == "/tmp/hosts.txt"
    assert "-Pn" in cmd
    assert "192.168.1.0/24" not in cmd  # the list replaces the range


def test_command_range_batch_keeps_discovery():
    # Chunking a whole range must NOT add -Pn: most addresses are dead and
    # port-scanning them would be far slower than letting nmap dismiss them.
    cmd = nmap_scan.build_command("nmap", "192.168.1.0/24", targets_file="/tmp/hosts.txt")
    assert "-iL" in cmd and "-Pn" not in cmd


def test_command_host_timeout_clamped():
    cmd = nmap_scan.build_command("nmap", "10.0.0.0/24", host_timeout=99999)
    assert cmd[cmd.index("--host-timeout") + 1] == "600s"
    low = nmap_scan.build_command("nmap", "10.0.0.0/24", host_timeout=0)
    assert low[low.index("--host-timeout") + 1] == "5s"


def test_estimate_timeout_scales_with_the_work():
    assert nmap_scan.estimate_timeout(1, True) == nmap_scan.DEFAULT_TIMEOUT   # floor
    assert nmap_scan.estimate_timeout(100, True) == 900                       # 100 * 6s * 1.5
    assert nmap_scan.estimate_timeout(100, False) == nmap_scan.DEFAULT_TIMEOUT
    assert nmap_scan.estimate_timeout(100000, True) == nmap_scan.MAX_TIMEOUT  # ceiling
    # The old fixed 240 s was shorter than a single -T2 host scan.
    assert nmap_scan.estimate_timeout(254, True) > 240


def test_resolve_targets_defaults_to_whole_range():
    assert nmap_scan.resolve_targets("192.168.1.0/30", None) == ["192.168.1.1", "192.168.1.2"]


def test_resolve_targets_dedupes_preserving_order():
    got = nmap_scan.resolve_targets("192.168.1.0/24", ["192.168.1.5", "192.168.1.2", "192.168.1.5"])
    assert got == ["192.168.1.5", "192.168.1.2"]


def test_resolve_targets_rejects_address_outside_the_authorized_range():
    with pytest.raises(ValueError, match="outside"):
        nmap_scan.resolve_targets("192.168.1.0/24", ["192.168.1.5", "10.0.0.1"])


def test_resolve_targets_rejects_garbage_and_empty():
    with pytest.raises(ValueError, match="Invalid host address"):
        nmap_scan.resolve_targets("192.168.1.0/24", ["not-an-ip"])
    with pytest.raises(ValueError, match="No hosts selected"):
        nmap_scan.resolve_targets("192.168.1.0/24", [])


def test_resolve_targets_still_validates_the_cidr():
    with pytest.raises(ValueError):
        nmap_scan.resolve_targets("not-a-cidr", ["192.168.1.1"])


def test_batches_are_bounded(temp_db, monkeypatch):
    _fake_nmap(monkeypatch)
    sizes = []

    def fake(nmap, network, options, batch, skip, timeout, is_cancelled):
        sizes.append(len(batch))
        return _xml_for(batch)

    monkeypatch.setattr(nmap_scan, "_run_batch", fake)

    async def go():
        await nmap_scan.start_deep_scan("192.168.1.0/24", hosts=_ips(20))
        await nmap_scan._task

    asyncio.run(go())
    assert sizes == [8, 8, 4]
    assert max(sizes) <= nmap_scan.HOSTS_PER_BATCH


def test_each_batch_is_saved_before_the_next_starts(temp_db, monkeypatch):
    _fake_nmap(monkeypatch)
    already_saved = []

    def fake(nmap, network, options, batch, skip, timeout, is_cancelled):
        already_saved.append(len(db.list_discovered_hosts()))
        return _xml_for(batch)

    monkeypatch.setattr(nmap_scan, "_run_batch", fake)

    async def go():
        await nmap_scan.start_deep_scan("192.168.1.0/24", hosts=_ips(20))
        await nmap_scan._task

    asyncio.run(go())
    assert already_saved == [0, 8, 16], "results were only written at the very end"
    st = nmap_scan.status()
    assert st["status"] == "done" and st["scanned"] == 20 and st["found"] == 20


def test_timeout_keeps_the_batches_that_finished(temp_db, monkeypatch):
    _fake_nmap(monkeypatch)

    def fake(nmap, network, options, batch, skip, timeout, is_cancelled):
        if batch[0] == "192.168.1.9":
            raise TimeoutError("nmap timed out after 240s")
        return _xml_for(batch)

    monkeypatch.setattr(nmap_scan, "_run_batch", fake)

    async def go():
        await nmap_scan.start_deep_scan("192.168.1.0/24", hosts=_ips(20))
        await nmap_scan._task

    asyncio.run(go())
    st = nmap_scan.status()
    assert st["status"] == "partial"
    assert st["scanned"] == 8 and st["found"] == 8
    assert len(db.list_discovered_hosts()) == 8, "4 minutes of scanning was thrown away"
    assert "kept" in st["error"]


def test_cancel_keeps_the_batches_that_finished(temp_db, monkeypatch):
    _fake_nmap(monkeypatch)

    def fake(nmap, network, options, batch, skip, timeout, is_cancelled):
        if batch[0] == "192.168.1.9":
            nmap_scan.cancel()
            raise asyncio.CancelledError()
        return _xml_for(batch)

    monkeypatch.setattr(nmap_scan, "_run_batch", fake)

    async def go():
        await nmap_scan.start_deep_scan("192.168.1.0/24", hosts=_ips(20))
        await nmap_scan._task

    asyncio.run(go())
    st = nmap_scan.status()
    assert st["status"] == "cancelled"
    assert st["found"] == 8 and len(db.list_discovered_hosts()) == 8


def test_timeout_with_nothing_saved_is_an_error(temp_db, monkeypatch):
    _fake_nmap(monkeypatch)

    def fake(nmap, network, options, batch, skip, timeout, is_cancelled):
        raise TimeoutError("nmap timed out after 240s")

    monkeypatch.setattr(nmap_scan, "_run_batch", fake)

    async def go():
        await nmap_scan.start_deep_scan("192.168.1.0/24", hosts=_ips(4))
        await nmap_scan._task

    asyncio.run(go())
    st = nmap_scan.status()
    assert st["status"] == "error" and st["scanned"] == 0
    assert db.list_discovered_hosts() == []


def test_Pn_needs_sweep_evidence_not_just_a_host_list(temp_db, monkeypatch):
    _fake_nmap(monkeypatch)
    flags = []

    def fake(nmap, network, options, batch, skip, timeout, is_cancelled):
        flags.append(skip)
        return _xml_for(batch)

    monkeypatch.setattr(nmap_scan, "_run_batch", fake)
    hosts = _ips(2)
    db.upsert_discovered_host(hosts[0], None, 1.0, None)                    # the sweep saw it
    db.upsert_target({"name": "srv", "type": "ping", "address": hosts[1]})  # the operator monitors it

    async def go():
        await nmap_scan.start_deep_scan("192.168.1.0/24", hosts=hosts)
        await nmap_scan._task
        await nmap_scan.start_deep_scan("192.168.1.0/24", hosts=[hosts[0], "192.168.1.9"])
        await nmap_scan._task
        await nmap_scan.start_deep_scan("192.168.1.0/30")                   # a whole range: never -Pn
        await nmap_scan._task

    asyncio.run(go())
    # One unproven address drops -Pn for its batch: letting nmap run its own discovery is
    # gentler than hammering 100 ports on a machine nobody has seen answer (AGENTS §10).
    assert flags == [True, False, False]
    assert nmap_scan.status()["scope"] == "range"


def test_budget_defaults_to_the_estimate_and_honours_an_override(temp_db, monkeypatch):
    _fake_nmap(monkeypatch)
    monkeypatch.setattr(nmap_scan, "_run_batch",
                        lambda *a, **k: "<nmaprun></nmaprun>")
    ips = _ips(40)

    async def go():
        auto = await nmap_scan.start_deep_scan("192.168.1.0/24", hosts=ips)
        await nmap_scan._task
        manual = await nmap_scan.start_deep_scan("192.168.1.0/24", hosts=ips, timeout=120)
        await nmap_scan._task
        capped = await nmap_scan.start_deep_scan("192.168.1.0/24", hosts=ips, timeout=99999)
        await nmap_scan._task
        return auto, manual, capped

    auto, manual, capped = asyncio.run(go())
    assert auto["timeout"] == nmap_scan.estimate_timeout(40, True)
    assert manual["timeout"] == 120
    assert capped["timeout"] == nmap_scan.MAX_TIMEOUT


def test_mock_mode_honours_an_explicit_host_list(temp_db):
    async def go():
        snap = await nmap_scan.start_deep_scan("192.168.1.0/24", mock=True,
                                               hosts=["192.168.1.7", "192.168.1.9"])
        await nmap_scan._task
        return snap

    snap = asyncio.run(go())
    assert snap["total"] == 2 and snap["scope"] == "hosts"
    assert {h["ip"] for h in db.list_discovered_hosts()} == {"192.168.1.7", "192.168.1.9"}
    assert nmap_scan.status()["scanned"] == 2


def test_api_rejects_a_host_list_outside_the_range(temp_db):
    from fastapi.testclient import TestClient

    from app.main import app
    client = TestClient(app)  # no context manager: keep the collector stopped
    r = client.post("/api/discovery/deepscan",
                    json={"cidr": "192.168.1.0/24", "hosts": ["10.0.0.1"], "mock": True})
    assert r.status_code == 422
    assert "outside" in r.json()["detail"]