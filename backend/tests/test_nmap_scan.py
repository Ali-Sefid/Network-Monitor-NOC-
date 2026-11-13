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


# --- safe command building ---

def test_command_safe_defaults():
    cmd = nmap_scan.build_command("nmap", "192.168.1.0/24")
    assert "-sT" in cmd                       # unprivileged connect scan
    assert "-T2" in cmd                       # polite timing
    assert cmd[cmd.index("--top-ports") + 1] == "100"
    assert "-oX" in cmd and "-" in cmd        # XML to stdout
    assert "-sV" in cmd and "--version-light" in cmd
    # never aggressive
    assert "-sC" not in cmd and "-A" not in cmd and "--script" not in cmd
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