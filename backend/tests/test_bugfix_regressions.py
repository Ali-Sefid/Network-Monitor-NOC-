"""Regression tests for the bug sweep fixes.

Each test names the defect it locks in. All DB work uses tmp_path; no test
performs real network I/O (collectors and ping are monkeypatched).
"""
import asyncio
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from app import alerts, bandwidth, database as db, discovery, nmap_scan, runtime, scheduler, targets
from app.config import settings


@pytest.fixture()
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "regress.db"))
    monkeypatch.setattr(settings, "down_after_samples", 3)
    monkeypatch.setattr(settings, "latency_threshold_ms", 500.0)
    db.init_db()
    alerts._fail_counts.clear()
    alerts._latency_opened_at.clear()
    yield
    alerts._fail_counts.clear()
    alerts._latency_opened_at.clear()


@pytest.fixture()
def scan_state():
    """Isolate the module-level sweep state between tests."""
    for mod in (discovery, nmap_scan):
        mod._state = None
        mod._task = None
        mod._cancel = None
    yield
    for mod in (discovery, nmap_scan):
        mod._state = None
        mod._task = None
        mod._cancel = None


def _sample(target="r1", up=True, latency=10.0):
    return {"target": target, "up": up, "latency_ms": latency,
            "status_code": None, "cpu": None, "mem": None, "extra": None}


# --- #1 the collector must survive a failing cycle ---------------------------

def test_collector_survives_db_exception(temp_db, monkeypatch):
    db.upsert_target({"name": "r1", "type": "host", "address": "localhost"})

    def boom(**kwargs):
        raise RuntimeError("database is locked")

    monkeypatch.setattr(db, "insert_sample", boom)

    async def go():
        stop = asyncio.Event()
        task = asyncio.create_task(scheduler.collection_loop(stop))
        await asyncio.sleep(0.4)
        alive = not task.done()
        stop.set()
        await asyncio.wait_for(task, 5)
        return alive

    assert asyncio.run(go()) is True, "collector died after one failed cycle"


def test_collector_survives_maintenance_exception(temp_db, monkeypatch):
    db.upsert_target({"name": "r1", "type": "host", "address": "localhost"})

    def boom():
        raise RuntimeError("locked")

    monkeypatch.setattr(db, "prune_samples", boom)

    async def go():
        stop = asyncio.Event()
        task = asyncio.create_task(scheduler.collection_loop(stop))
        await asyncio.sleep(0.4)
        alive = not task.done()
        stop.set()
        await asyncio.wait_for(task, 5)
        return alive

    assert asyncio.run(go()) is True


# --- #4 checks run concurrently, bounded ------------------------------------

def test_checks_run_concurrently(temp_db, monkeypatch):
    live = 0
    peak = 0

    def slow_collect(target):
        nonlocal live, peak
        live += 1
        peak = max(peak, live)
        time.sleep(0.2)
        live -= 1
        return _sample(target["name"])

    monkeypatch.setattr(scheduler, "collect_target", slow_collect)
    names = [f"t{i}" for i in range(6)]

    start = time.perf_counter()
    asyncio.run(scheduler.run_once([{"name": n, "type": "host", "address": ""} for n in names]))
    elapsed = time.perf_counter() - start

    assert peak > 1, "checks ran sequentially"
    assert elapsed < 1.0, f"cycle took {elapsed:.2f}s; sequential would be ~1.2s"
    assert peak <= scheduler.MAX_CONCURRENT_CHECKS


# --- #5 a failed check is recorded as downtime ------------------------------

def test_failed_check_records_down_sample(temp_db, monkeypatch):
    def boom(target):
        raise ValueError("bad port")

    monkeypatch.setattr(scheduler, "collect_target", boom)
    asyncio.run(scheduler.run_once([{"name": "r1", "type": "service", "address": "h", "port": 1}]))

    rows = db.history("r1", 60)
    assert len(rows) == 1
    assert rows[0]["up"] == 0


# --- #2 one failing probe must not orphan the rest --------------------------

def test_probe_failure_does_not_lose_other_hosts(temp_db, monkeypatch, scan_state):
    def flaky(ip, timeout=1):
        if ip == "192.168.1.3":
            raise OSError("probe blew up")
        return (ip in {"192.168.1.1", "192.168.1.5"}, 2.0)

    monkeypatch.setattr(discovery, "ping_host", flaky)
    monkeypatch.setattr(discovery, "_reverse_dns", lambda ip: None)

    async def go():
        await discovery.start_scan("192.168.1.0/28", concurrency=4, timeout=1)
        await discovery._task

    asyncio.run(go())
    found = {h["ip"] for h in db.list_discovered_hosts()}
    assert {"192.168.1.1", "192.168.1.5"} <= found, "healthy probes were abandoned"
    assert discovery.status()["scan"]["status"] == "error"


def test_probe_failure_does_not_leak_into_next_scan(temp_db, monkeypatch, scan_state):
    monkeypatch.setattr(discovery, "_reverse_dns", lambda ip: None)

    async def go():
        monkeypatch.setattr(discovery, "ping_host", lambda ip, timeout=1: (ip == "192.168.1.1", 1.0))
        await discovery.start_scan("192.168.1.0/29", concurrency=2, timeout=1)
        first_id = discovery._state["id"]
        await discovery._task

        monkeypatch.setattr(discovery, "ping_host", lambda ip, timeout=1: (ip == "192.168.1.2", 1.0))
        await discovery.start_scan("192.168.1.0/29", concurrency=2, timeout=1)
        second_id = discovery._state["id"]
        await discovery._task
        return first_id, second_id

    first_id, second_id = asyncio.run(go())
    assert first_id != second_id
    by_ip = {h["ip"]: h["scan_id"] for h in db.list_discovered_hosts()}
    assert by_ip["192.168.1.1"] == first_id
    assert by_ip["192.168.1.2"] == second_id


# --- #3 nmap stderr must not deadlock ---------------------------------------

def test_nmap_large_stderr_does_not_deadlock():
    # >64KB of stderr would fill an unread PIPE and hang the old implementation.
    script = (
        "import sys;"
        "sys.stderr.write('E' * 300000);"
        "sys.stdout.write('<nmaprun></nmaprun>');"
    )
    xml = nmap_scan._run_nmap([sys.executable, "-c", script], timeout=20, is_cancelled=lambda: False)
    assert xml == "<nmaprun></nmaprun>"


def test_nmap_error_text_still_reported():
    script = "import sys; sys.stderr.write('boom detail'); sys.exit(3)"
    with pytest.raises(RuntimeError, match="boom detail"):
        nmap_scan._run_nmap([sys.executable, "-c", script], timeout=20, is_cancelled=lambda: False)


# --- #8 lowering the threshold still alerts ---------------------------------

def test_down_alert_uses_ge_not_eq(temp_db, monkeypatch):
    monkeypatch.setattr(settings, "down_after_samples", 5)
    for _ in range(4):
        alerts.evaluate(_sample(up=False))
    assert db.active_alerts() == []
    # Operator lowers the threshold while the target is already failing.
    monkeypatch.setattr(settings, "down_after_samples", 3)
    alerts.evaluate(_sample(up=False))
    assert len(db.active_alerts()) == 1


def test_down_alert_opens_only_once(temp_db):
    for _ in range(8):
        alerts.evaluate(_sample(up=False))
    assert len(db.active_alerts()) == 1


# --- #9 latency hysteresis and cooldown -------------------------------------

def test_latency_hysteresis_prevents_flap(temp_db):
    alerts.evaluate(_sample(latency=900.0))
    assert len(db.active_alerts()) == 1
    # Between 80% of threshold and the threshold: must stay open, not resolve.
    alerts.evaluate(_sample(latency=450.0))
    assert len(db.active_alerts()) == 1
    alerts.evaluate(_sample(latency=20.0))
    assert db.active_alerts() == []


def test_latency_cooldown_damps_reopen(temp_db):
    alerts.evaluate(_sample(latency=900.0))
    alerts.evaluate(_sample(latency=20.0))
    assert db.active_alerts() == []
    alerts.evaluate(_sample(latency=950.0))
    assert db.active_alerts() == [], "re-opened inside the cooldown window"


# --- #11 no write when there is nothing to resolve --------------------------

def test_healthy_sample_does_not_write(temp_db, monkeypatch):
    calls = []
    monkeypatch.setattr(db, "resolve_alerts", lambda *a, **k: calls.append(a))
    alerts.evaluate(_sample(up=True, latency=10.0))
    assert calls == []


# --- #10 active alerts fetched once per cycle -------------------------------

def test_cycle_reads_active_alerts_once(temp_db, monkeypatch):
    reads = []
    original = db.active_alerts

    def counted():
        reads.append(1)
        return original()

    monkeypatch.setattr(db, "active_alerts", counted)
    monkeypatch.setattr(scheduler, "collect_target", lambda t: _sample(t["name"]))
    asyncio.run(scheduler.run_once([{"name": f"t{i}", "type": "host", "address": ""} for i in range(5)]))
    assert len(reads) == 1, f"active_alerts queried {len(reads)} times for 5 targets"


# --- #7 SNMP port validation ------------------------------------------------

@pytest.mark.parametrize("port", [0, -1, 70000])
def test_snmp_port_rejected(port):
    with pytest.raises(ValueError):
        targets.validate_target({"name": "sw", "type": "snmp", "address": "10.0.0.1", "port": port})


def test_snmp_port_valid_accepted():
    t = targets.validate_target({"name": "sw", "type": "snmp", "address": "10.0.0.1", "port": 161})
    assert t["port"] == 161


# --- #12 a bad TOML entry must not prevent boot -----------------------------

def test_bad_toml_entry_skipped(tmp_path, monkeypatch):
    p = tmp_path / "targets.toml"
    p.write_text(
        '[[targets]]\nname = "good"\ntype = "ping"\naddress = "10.0.0.1"\n'
        '[[targets]]\nname = "bad"\ntype = "carrier-pigeon"\naddress = "x"\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(settings, "targets_file", str(p))
    loaded = targets.load_targets()
    assert [t["name"] for t in loaded] == ["good"]


def test_malformed_toml_falls_back_to_defaults(tmp_path, monkeypatch):
    p = tmp_path / "targets.toml"
    p.write_text("[[targets]\nname = broken", encoding="utf-8")
    monkeypatch.setattr(settings, "targets_file", str(p))
    loaded = targets.load_targets()
    assert len(loaded) == len(targets.DEFAULT_TARGETS)


# --- #13 public ranges need explicit opt-in ---------------------------------

def test_public_range_rejected():
    with pytest.raises(ValueError, match="not a private range"):
        discovery.ensure_authorized_range("8.8.8.0/24")


def test_private_range_allowed():
    discovery.ensure_authorized_range("192.168.200.0/24")


def test_public_range_allowed_with_optin():
    discovery.ensure_authorized_range("8.8.8.0/24", allow_public=True)


def test_start_scan_rejects_public(temp_db, scan_state):
    with pytest.raises(ValueError):
        asyncio.run(discovery.start_scan("8.8.8.0/24"))


def test_deep_scan_rejects_public(temp_db, scan_state):
    with pytest.raises(ValueError):
        asyncio.run(nmap_scan.start_deep_scan("8.8.8.0/24", mock=True))


# --- #6 SNMP community is redacted but preserved on edit --------------------

@pytest.fixture()
def client(temp_db):
    from app.main import app
    # No context manager: skip lifespan so the background collector never starts.
    return TestClient(app)


def test_community_redacted_in_api(client):
    r = client.post("/api/targets", json={"name": "sw", "type": "snmp", "address": "10.0.0.1",
                                          "transport": "mock", "community": "s3cret", "port": 161})
    assert r.status_code == 201
    assert r.json()["community"] == ""
    assert r.json()["community_set"] is True
    listed = client.get("/api/targets").json()
    sw = next(t for t in listed if t["name"] == "sw")
    assert sw["community"] == ""
    assert sw["community_set"] is True
    assert "s3cret" not in client.get("/api/targets").text
    # The collector still needs the real value.
    assert db.get_target("sw")["community"] == "s3cret"


def test_blank_community_on_edit_keeps_stored(client):
    client.post("/api/targets", json={"name": "sw", "type": "snmp", "address": "10.0.0.1",
                                      "transport": "mock", "community": "s3cret", "port": 161})
    r = client.put("/api/targets/sw", json={"name": "sw", "type": "snmp", "address": "10.0.0.9",
                                           "transport": "mock", "community": "", "port": 161})
    assert r.status_code == 200
    assert db.get_target("sw")["community"] == "s3cret"
    assert db.get_target("sw")["address"] == "10.0.0.9"


def test_explicit_community_change_applies(client):
    client.post("/api/targets", json={"name": "sw", "type": "snmp", "address": "10.0.0.1",
                                      "transport": "mock", "community": "old", "port": 161})
    client.put("/api/targets/sw", json={"name": "sw", "type": "snmp", "address": "10.0.0.1",
                                        "transport": "mock", "community": "new", "port": 161})
    assert db.get_target("sw")["community"] == "new"


# --- low: bandwidth counter math must not invent traffic ---------------------

def _bw_sample(ts, interfaces, uptime=1000.0):
    return {"ts": ts, "up": 1, "extra": {"uptime_seconds": uptime, "interfaces": interfaces}}


def _bw_iface(idx, in_oct, out_oct):
    return {"index": idx, "name": f"if{idx}", "oper_status": "up",
            "in_octets": in_oct, "out_octets": out_oct}


def test_64bit_counter_reset_dropped_not_fabricated():
    # A 64-bit counter going backwards is a reset. Adding 2**32 (the old behaviour)
    # would report a ~34 Gbps spike on a link that simply restarted its counters.
    over32 = bandwidth.COUNTER32_MAX + 5_000_000
    samples = [
        _bw_sample(0, [_bw_iface(1, over32, 1_000_000)]),
        _bw_sample(10, [_bw_iface(1, 1_000, 1_125_000)]),
    ]
    pts = bandwidth.interface_rates(samples)[0]["points"]
    assert pts[0]["in_bps"] is None
    assert pts[0]["out_bps"] == 100_000.0  # the healthy direction still reports


def test_32bit_wrap_at_boundary_still_corrected():
    prev = bandwidth.COUNTER32_MAX - 1
    samples = [
        _bw_sample(0, [_bw_iface(1, prev, prev)]),
        _bw_sample(10, [_bw_iface(1, 0, 0)]),
    ]
    pts = bandwidth.interface_rates(samples)[0]["points"]
    assert pts[0]["in_bps"] == 0.8  # one byte over 10 s


def test_null_and_garbage_counters_do_not_raise():
    for bad in (None, "abc", {}):
        samples = [
            _bw_sample(0, [_bw_iface(1, bad, 1_000_000)]),
            _bw_sample(10, [_bw_iface(1, bad, 1_125_000)]),
        ]
        pts = bandwidth.interface_rates(samples)[0]["points"]
        assert pts[0]["in_bps"] is None
        assert pts[0]["out_bps"] == 100_000.0


def test_absent_counters_are_not_treated_as_zero():
    # Defaulting a missing counter to 0 would fabricate a rate from nothing.
    samples = [
        _bw_sample(0, [{"index": 1, "name": "if1", "oper_status": "up"}]),
        _bw_sample(10, [{"index": 1, "name": "if1", "oper_status": "up"}]),
    ]
    assert bandwidth.interface_rates(samples) == []


def test_unusable_interface_index_skipped():
    samples = [
        _bw_sample(0, [_bw_iface(None, 0, 0), _bw_iface("abc", 0, 0), _bw_iface(2, 0, 0)]),
        _bw_sample(10, [_bw_iface(None, 9, 9), _bw_iface("abc", 9, 9), _bw_iface(2, 125_000, 0)]),
    ]
    out = bandwidth.interface_rates(samples)
    assert [i["index"] for i in out] == [2]


def test_interfaces_not_a_list_is_tolerated():
    for ifaces in (None, {}, "nope"):
        samples = [{"ts": 0, "up": 1, "extra": {"interfaces": ifaces}},
                   {"ts": 10, "up": 1, "extra": {"interfaces": ifaces}}]
        assert bandwidth.interface_rates(samples) == []


def test_bandwidth_endpoint_survives_null_counters(client):
    client.post("/api/targets", json={"name": "sw", "type": "snmp",
                                      "address": "10.0.0.1", "transport": "mock"})

    def extra(in_oct, out_oct):
        return {"uptime_seconds": 1000.0, "interfaces": [_bw_iface(1, in_oct, out_oct)]}

    db.insert_sample("sw", True, extra=extra(None, 1_000_000))
    db.insert_sample("sw", True, extra=extra(None, 1_125_000))
    now = time.time()
    with db.get_conn() as conn:
        ids = [r[0] for r in conn.execute("SELECT id FROM samples WHERE target='sw' ORDER BY id")]
        conn.execute("UPDATE samples SET ts=? WHERE id=?", (now - 10, ids[0]))
        conn.execute("UPDATE samples SET ts=? WHERE id=?", (now, ids[1]))

    r = client.get("/api/targets/sw/bandwidth?minutes=60")
    assert r.status_code == 200  # used to be a 500 from int(None)
    point = r.json()["interfaces"][0]["points"][0]
    assert point["in_bps"] is None
    assert point["out_bps"] == 100_000.0


# --- low: nmap availability must not walk PATH on every poll -----------------

@pytest.fixture()
def nmap_cache():
    nmap_scan._availability_cache = None
    yield
    nmap_scan._availability_cache = None


def test_availability_resolved_once_across_polls(nmap_cache, monkeypatch):
    calls = []

    def fake_find():
        calls.append(1)
        return "/usr/bin/nmap"

    monkeypatch.setattr(nmap_scan, "find_nmap", fake_find)
    for _ in range(50):  # the UI polls discovery status every second
        assert nmap_scan.nmap_available() is True
    assert len(calls) == 1


def test_availability_cache_expires(nmap_cache, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(nmap_scan.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(nmap_scan, "find_nmap", lambda: "/usr/bin/nmap")
    assert nmap_scan.nmap_available() is True

    monkeypatch.setattr(nmap_scan, "find_nmap", lambda: None)
    clock[0] += nmap_scan._AVAILABILITY_TTL - 1
    assert nmap_scan.nmap_available() is True  # still inside the TTL
    clock[0] += 2
    assert nmap_scan.nmap_available() is False  # re-resolved


def test_real_scan_resolution_is_never_cached(nmap_cache, monkeypatch):
    monkeypatch.setattr(nmap_scan, "_IS_WINDOWS", False)
    monkeypatch.setattr(nmap_scan.shutil, "which", lambda name: None)
    assert nmap_scan.nmap_available() is False

    monkeypatch.setattr(nmap_scan.shutil, "which", lambda name: "/usr/bin/nmap")
    assert nmap_scan.nmap_available() is False  # the UI hint may lag briefly
    assert nmap_scan.find_nmap() == "/usr/bin/nmap"  # but a scan sees it immediately


# --- sweep 2: renaming a target must not destroy its history -----------------

def _rollup(target: str, bucket: int = 1_700_000_000) -> None:
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO uptime_rollup(target,bucket,samples,up_samples,down_seconds,outages,longest_outage_s) "
            "VALUES(?,?,?,?,?,?,?)", (target, bucket, 10, 9, 60.0, 1, 60.0))


def test_rename_takes_history_alerts_and_rollups_along(temp_db):
    db.upsert_target({"name": "old", "type": "ping", "address": "127.0.0.1"})
    db.insert_sample("old", True, latency_ms=5)
    db.open_alert("old", "down", "was down")
    _rollup("old")

    db.rename_target("old", "new")

    assert db.get_target("old") is None
    assert db.get_target("new")["address"] == "127.0.0.1"
    assert len(db.history("new", 60)) == 1, "renaming a device threw away its samples"
    assert db.history("old", 60) == []
    assert [a["target"] for a in db.active_alerts()] == ["new"]
    with db.get_conn() as conn:
        rows = conn.execute("SELECT target FROM uptime_rollup").fetchall()
    assert [r["target"] for r in rows] == ["new"], "the SLA record did not follow the rename"


def test_api_rename_keeps_the_history_endpoint_working(client):
    client.post("/api/targets", json={"name": "r1", "type": "ping", "address": "127.0.0.1"})
    db.insert_sample("r1", True, latency_ms=7)
    r = client.put("/api/targets/r1", json={"name": "core", "type": "ping", "address": "127.0.0.1"})
    assert r.status_code == 200
    assert client.get("/api/targets/r1/history").status_code == 404
    kept = client.get("/api/targets/core/history?minutes=60")
    assert kept.status_code == 200
    assert len(kept.json()["samples"]) == 1


def test_rename_onto_an_existing_name_is_still_a_conflict(client):
    client.post("/api/targets", json={"name": "a", "type": "ping", "address": "127.0.0.1"})
    client.post("/api/targets", json={"name": "b", "type": "ping", "address": "127.0.0.2"})
    db.insert_sample("a", True, latency_ms=1)
    assert client.put("/api/targets/a", json={"name": "b", "type": "ping", "address": "127.0.0.1"}).status_code == 409
    assert len(db.history("a", 60)) == 1, "a rejected rename must not touch the data"


# --- sweep 2: deleting one discovered host must be undoable ------------------

def test_delete_one_host_hands_back_the_full_row(client):
    db.upsert_discovered_host("192.168.200.5", "printer", 3.2, 1)
    db.upsert_deep_scan("192.168.200.5", "printer",
                        [{"port": 9100, "protocol": "tcp", "service": "jetdirect",
                          "product": "HP JetDirect", "version": None}], "HP LaserJet")
    r = client.delete("/api/discovery/hosts/192.168.200.5")
    assert r.status_code == 200
    host = r.json()["host"]
    assert host["ip"] == "192.168.200.5" and host["hostname"] == "printer"
    assert host["os_guess"] == "HP LaserJet" and host["open_ports"][0]["port"] == 9100
    assert db.list_discovered_hosts() == []

    restored = client.post("/api/discovery/hosts/restore", json={"hosts": [host]})
    assert restored.json()["restored"] == 1
    back = db.list_discovered_hosts()[0]
    assert back["open_ports"][0]["port"] == 9100 and back["os_guess"] == "HP LaserJet"
    assert back["latency_ms"] == 3.2


def test_deleting_an_unknown_host_is_a_404(client):
    r = client.delete("/api/discovery/hosts/192.168.200.99")
    assert r.status_code == 404
    assert "no longer" in r.json()["detail"]


# --- sweep 2: the saved-ranges revision guard must survive concurrency -------

def test_concurrent_range_saves_cannot_both_win(temp_db):
    db.replace_saved_ranges([{"name": "seed", "cidr": "192.168.200.0/24"}])
    base = db.get_ranges_revision()

    def save(i: int) -> bool:
        return db.replace_saved_ranges([{"name": f"op{i}", "cidr": "192.168.200.0/24"}], base_rev=base)

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(save, range(8)))

    assert sum(results) == 1, "two operators both wrote over the same revision"
    assert db.get_ranges_revision() == base + 1
    assert len(db.get_saved_ranges()) == 1


# --- sweep 2: retention must cover the largest chart window ------------------

def test_six_hour_window_keeps_six_hours_of_samples(temp_db):
    assert settings.history_minutes >= 360, "the 6h chart window would silently show less history"
    old = time.time() - 5 * 3600
    with db.get_conn() as conn:
        conn.execute("INSERT INTO samples(target,ts,up,latency_ms) VALUES(?,?,?,?)", ("r1", old, 1, 4.0))
    db.prune_samples()
    assert len(db.history("r1", 360)) == 1


# --- sweep 2: alert state must not outlive its target ------------------------

def test_prune_forgets_deleted_targets(temp_db):
    knobs = {"down_after_samples": 3, "latency_threshold_ms": 500.0}
    for _ in range(2):
        alerts.evaluate(_sample("r1", up=False), active=set(), knobs=knobs)
    alerts._latency_opened_at["r1"] = time.time()
    assert alerts._fail_counts["r1"] == 2

    alerts.prune({"someone-else"})

    assert "r1" not in alerts._fail_counts and "r1" not in alerts._latency_opened_at
    # Re-added under the same name: its first failure must not trip a 3-strike alert.
    alerts.evaluate(_sample("r1", up=False), active=set(), knobs=knobs)
    assert db.active_alerts() == []


def test_collection_cycle_prunes_state_of_removed_targets(temp_db, monkeypatch):
    alerts._fail_counts["gone"] = 2
    monkeypatch.setattr(scheduler, "collect_target", lambda t: _sample(t["name"]))
    asyncio.run(scheduler.run_once([{"name": "r1", "type": "host", "address": "localhost"}]))
    assert "gone" not in alerts._fail_counts
    assert "r1" in alerts._fail_counts or db.history("r1", 60), "the live target was pruned too"


# --- sweep 2: blocking settings reads stay off the event loop ----------------

def test_runtime_knobs_are_read_on_a_worker_thread(temp_db, monkeypatch):
    db.upsert_target({"name": "r1", "type": "host", "address": "localhost"})
    monkeypatch.setattr(scheduler, "collect_target", lambda t: _sample(t["name"]))
    seen: list[threading.Thread] = []
    real = runtime.get_runtime

    def spy():
        seen.append(threading.current_thread())
        return real()

    monkeypatch.setattr(runtime, "get_runtime", spy)

    async def go():
        stop = asyncio.Event()
        task = asyncio.create_task(scheduler.collection_loop(stop))
        await asyncio.sleep(0.3)
        stop.set()
        await asyncio.wait_for(task, 5)

    asyncio.run(go())
    assert len(seen) == 1, "the cycle should read runtime settings once"
    assert all(t is not threading.main_thread() for t in seen), "SQLite ran on the event loop"


# --- sweep 3: a snapshot-then-delete clear must be one transaction -----------

class _MidflightWriter:
    """A write on a second connection, started while a clear sits between its snapshot
    and its DELETE.

    Taking the write lock up front (BEGIN IMMEDIATE) makes the intruder wait for the
    DELETE to commit, so what the clear returns really is what it removed. Run the same
    code without the transaction and the write lands in the gap: the row is deleted
    although no snapshot ever mentioned it, so Undo restores the wrong list.
    """

    def __init__(self, write):
        self.write = write
        self.thread = None
        self.fired = False

    def fire(self):
        self.thread = threading.Thread(target=self.write, daemon=True)
        self.thread.start()

    def landed(self):
        self.thread.join(5)
        assert not self.thread.is_alive(), "the racing write never finished"


def _race_the_snapshot(monkeypatch, marker, racer):
    """Hook the snapshot SELECT itself, so the intruder starts exactly inside the gap."""
    real_connect = db._connect

    class Wrapped:
        def __init__(self, inner):
            self.inner = inner

        def __getattr__(self, name):
            return getattr(self.inner, name)

        def execute(self, sql, *args):
            if marker in sql and not racer.fired:
                racer.fired = True
                racer.fire()
                time.sleep(0.15)  # long enough for an unserialized write to land
            return self.inner.execute(sql, *args)

    monkeypatch.setattr(db, "_connect", lambda: Wrapped(real_connect()))
    return racer


def _assert_raced(monkeypatch, marker, write):
    racer = _MidflightWriter(write)
    _race_the_snapshot(monkeypatch, marker, racer)
    return racer


def test_clearing_the_hosts_keeps_one_a_sweep_found_mid_clear(temp_db, monkeypatch):
    db.upsert_discovered_host("10.0.0.1", "gw", 1.0, 1)
    racer = _assert_raced(monkeypatch, "SELECT * FROM discovered_hosts",
                          lambda: db.upsert_discovered_host("10.0.0.2", "printer", 2.0, 1))
    snapshot = db.clear_discovered_hosts()
    racer.landed()
    assert [h["ip"] for h in snapshot] == ["10.0.0.1"]
    assert [h["ip"] for h in db.list_discovered_hosts()] == ["10.0.0.2"], \
        "the mid-clear host was deleted without ever appearing in the Undo snapshot"


def test_deleting_one_host_keeps_a_host_rescanned_mid_delete(temp_db, monkeypatch):
    db.upsert_discovered_host("10.0.0.1", "old", 1.0, 1)
    racer = _assert_raced(monkeypatch, "SELECT * FROM discovered_hosts WHERE ip",
                          lambda: db.upsert_discovered_host("10.0.0.1", "late", 4.0, 2))
    gone = db.delete_discovered_host("10.0.0.1")
    racer.landed()
    assert gone["hostname"] == "old"
    assert [h["hostname"] for h in db.list_discovered_hosts()] == ["late"], \
        "the sweep's fresh row was erased by a delete that had already decided its fate"


def test_clearing_the_archive_keeps_a_sweep_that_ended_mid_clear(temp_db, monkeypatch):
    first = db.create_scan("10.1.1.0/29", 8)
    db.finish_scan(first, "done", 8, 3)
    racer = _assert_raced(monkeypatch, "SELECT * FROM scans", lambda: db.finish_scan(
        db.create_scan("10.2.2.0/29", 8), "done", 8, 1))
    snapshot = db.clear_scans()
    racer.landed()
    assert [s["cidr"] for s in snapshot] == ["10.1.1.0/29"]
    assert [s["cidr"] for s in db.list_scans()] == ["10.2.2.0/29"], \
        "a sweep that closed during the clear vanished from the archive and from Undo"


def test_clearing_cdp_keeps_neighbors_found_mid_clear(temp_db, monkeypatch):
    db.replace_cdp_neighbors("sw1", [{"local_port": "Gi1/0", "neighbor_device": "ap1"}])
    racer = _assert_raced(monkeypatch, "SELECT * FROM cdp_neighbors",
                          lambda: db.replace_cdp_neighbors("sw2", [{"local_port": "Gi1/1",
                                                                    "neighbor_device": "ap2"}]))
    snapshot = db.clear_cdp_neighbors()
    racer.landed()
    assert [n["device"] for n in snapshot] == ["sw1"]
    assert [n["device"] for n in db.list_cdp_neighbors()] == ["sw2"]


def test_clearing_lldp_keeps_neighbors_found_mid_clear(temp_db, monkeypatch):
    db.replace_lldp_neighbors("sw1", [{"local_port": "eth1", "neighbor_device": "ap1"}])
    racer = _assert_raced(monkeypatch, "SELECT * FROM lldp_neighbors",
                          lambda: db.replace_lldp_neighbors("sw2", [{"local_port": "eth2",
                                                                     "neighbor_device": "ap2"}]))
    snapshot = db.clear_lldp_neighbors()
    racer.landed()
    assert [n["device"] for n in snapshot] == ["sw1"]
    assert [n["device"] for n in db.list_lldp_neighbors()] == ["sw2"]


# --- sweep 3: locked writers wait their turn, and a killed sweep is closed ---

def test_connections_carry_a_busy_timeout(temp_db):
    """The collector, a sweep and a deep scan write concurrently. Without a wait the
    second writer gets an instant 'database is locked' instead of its turn."""
    conn = db._connect()
    try:
        assert conn.execute("PRAGMA busy_timeout").fetchone()[0] >= 1000
    finally:
        conn.close()


def test_a_sweep_killed_mid_run_is_closed_at_boot(temp_db):
    """A backend that dies during a sweep leaves status='running' behind: Discover would
    show a frozen progress bar, keep the CIDR box disabled and refuse to clear."""
    sid = db.create_scan("10.7.7.0/29", 8)
    assert [s["status"] for s in db.list_scans() if s["id"] == sid] == ["running"]
    db.init_db()
    row = next(s for s in db.list_scans() if s["id"] == sid)
    assert row["status"] == "error"
    assert "interrupted" in (row["error"] or "")
    assert row["finished_at"], "the frozen sweep needs an end time for its duration"
