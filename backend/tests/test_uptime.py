"""Tests for uptime/SLA rollups and reporting (DB-backed, no network)."""
import time

import pytest

from app import database as db
from app import runtime
from app.config import settings


@pytest.fixture()
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "uptime.db"))
    db.init_db()
    yield


def _insert(target, ts, up):
    with db.get_conn() as conn:
        conn.execute("INSERT INTO samples(target,ts,up,latency_ms) VALUES(?,?,?,?)", (target, ts, int(up), 1.0))


def _rollup_row(target, bucket):
    with db.get_conn() as conn:
        return conn.execute("SELECT * FROM uptime_rollup WHERE target=? AND bucket=?", (target, bucket)).fetchone()


def _hour(ts: float) -> int:
    return int(ts // 3600) * 3600


def _one(rows, **kw):
    """Aggregate `rows` (all inside one hour) the way the rollup pass does."""
    out = db._rollup_stream(rows, **kw)
    return out[0] if out else db._new_bucket(0)


def test_aggregate_counts_downtime_and_outages():
    rows = [{"ts": 0, "up": 1}, {"ts": 10, "up": 0}, {"ts": 20, "up": 0}, {"ts": 30, "up": 1}]
    a = _one(rows)
    assert a["samples"] == 4
    assert a["up_samples"] == 2
    assert a["down_seconds"] == 20      # gaps after the two failed checks
    assert a["outages"] == 1            # one up->down transition
    assert a["longest_outage_s"] == 20


def test_aggregate_window_opens_down():
    a = _one([{"ts": 0, "up": 0}, {"ts": 10, "up": 1}])
    assert a["outages"] == 1
    assert a["down_seconds"] == 10


def test_aggregate_empty():
    a = _one([])
    assert a["samples"] == 0 and a["up_samples"] == 0 and a["outages"] == 0


def test_rollup_stream_splits_hours_and_carries_the_run():
    """One six-hour outage must stay one outage of six hours.

    Aggregating each hour on its own counted it once per bucket and capped the longest
    outage at 3600s, which made Reports show an outage a server had never had.
    """
    base = _hour(time.time()) - 6 * 3600
    rows = []
    for h in range(6):                    # down for the whole of six hours
        for i in range(4):
            rows.append({"ts": base + h * 3600 + i * 60, "up": 0})
    rows.append({"ts": base + 6 * 3600 + 60, "up": 1})   # recovery, next hour
    buckets = db._rollup_stream(rows)
    assert len(buckets) == 7              # the recovery sample lands in its own hour
    assert sum(b["outages"] for b in buckets) == 1
    assert sum(b["down_seconds"] for b in buckets) == 6 * 3600 + 60
    assert max(b["longest_outage_s"] for b in buckets) > 5 * 3600
    assert buckets[-1]["ends_down"] == 0 and buckets[-2]["ends_down"] == 1



def test_rollup_completed_hour_is_idempotent(temp_db):
    db.upsert_target({"name": "r1", "type": "ping", "address": "1.1.1.1"})
    past = int(time.time() // 3600) * 3600 - 3600
    _insert("r1", past + 0, True)
    _insert("r1", past + 10, False)
    _insert("r1", past + 20, True)
    db.rollup_completed_hours()
    row = _rollup_row("r1", past)
    assert row["samples"] == 3 and row["up_samples"] == 2 and row["outages"] == 1
    db.rollup_completed_hours()  # second pass must not duplicate
    with db.get_conn() as conn:
        assert conn.execute("SELECT COUNT(*) FROM uptime_rollup WHERE target='r1'").fetchone()[0] == 1


def test_rollup_leaves_current_hour_alone(temp_db):
    db.upsert_target({"name": "r1", "type": "ping", "address": "1.1.1.1"})
    now_bucket = int(time.time() // 3600) * 3600
    _insert("r1", now_bucket + 5, True)
    db.rollup_completed_hours()
    with db.get_conn() as conn:
        assert conn.execute("SELECT COUNT(*) FROM uptime_rollup").fetchone()[0] == 0


def test_pause_in_live_hour_closes_previous_hour_outage(temp_db, monkeypatch):
    hour = _hour(time.time())
    monkeypatch.setattr(time, "time", lambda: hour + 20)
    db.upsert_target({"name": "r1", "type": "ping", "address": "127.0.0.1"})
    _insert("r1", hour - 30, False)
    db.set_monitoring_paused("r1", True)
    db.rollup_completed_hours()

    target = db.uptime_report(2, 99.9)["targets"][0]
    assert target["downtime_seconds"] == target["longest_outage_seconds"] == 50
    assert target["samples"] == target["outages"] == 1


def test_three_hour_outage_is_one_outage_in_the_report(temp_db):
    """What the operator reads: a long outage must not look like an hourly flapping one."""
    db.upsert_target({"name": "r1", "type": "ping", "address": "1.1.1.1"})
    now_bucket = int(time.time() // 3600) * 3600
    for h in (3, 2, 1):
        for i in range(4):
            _insert("r1", now_bucket - h * 3600 + i * 60, False)
    _insert("r1", now_bucket + 30, True)
    db.rollup_completed_hours()
    t = db.uptime_report(24, 99.9)["targets"][0]
    assert t["outages"] == 1
    assert 7300 < t["longest_outage_seconds"] < 11000   # one run, not three hourly ones
    assert t["downtime_seconds"] > 7000                 # measured while it was still down


def test_report_combines_rollup_and_live_hour(temp_db):
    db.upsert_target({"name": "r1", "type": "ping", "address": "1.1.1.1"})
    now_bucket = int(time.time() // 3600) * 3600
    past = now_bucket - 3600
    for i, up in enumerate([True, True, True, False]):
        _insert("r1", past + i * 10, up)
    db.rollup_completed_hours()
    _insert("r1", now_bucket + 5, True)
    rep = db.uptime_report(24, 99.9)
    t = rep["targets"][0]
    assert t["samples"] == 5
    assert t["uptime_pct"] == 80.0      # 4 up of 5
    assert t["sla_met"] is False
    assert len(t["hours"]) == 2         # completed rollup + live partial hour
    assert rep["fleet"]["total"] == 1 and rep["fleet"]["meeting_sla"] == 0


def test_report_sla_met(temp_db):
    db.upsert_target({"name": "r1", "type": "ping", "address": "1.1.1.1"})
    now_bucket = int(time.time() // 3600) * 3600
    _insert("r1", now_bucket + 1, True)
    _insert("r1", now_bucket + 2, True)
    rep = db.uptime_report(24, 99.9)
    assert rep["targets"][0]["uptime_pct"] == 100.0
    assert rep["targets"][0]["sla_met"] is True
    assert rep["fleet"]["meeting_sla"] == 1


def test_report_handles_no_samples(temp_db):
    db.upsert_target({"name": "r1", "type": "ping", "address": "1.1.1.1"})
    t = db.uptime_report(24, 99.9)["targets"][0]
    assert t["samples"] == 0 and t["uptime_pct"] is None and t["sla_met"] is False


def test_prune_rollups_respects_retention(temp_db):
    db.upsert_target({"name": "r1", "type": "ping", "address": "1.1.1.1"})
    now_bucket = int(time.time() // 3600) * 3600
    old = now_bucket - 100 * 86400
    with db.get_conn() as conn:
        conn.execute("INSERT INTO uptime_rollup(target,bucket,samples,up_samples) VALUES(?,?,?,?)", ("r1", old, 10, 10))
        conn.execute("INSERT INTO uptime_rollup(target,bucket,samples,up_samples) VALUES(?,?,?,?)", ("r1", now_bucket - 3600, 10, 10))
    db.prune_rollups()  # default retention 90 days
    with db.get_conn() as conn:
        buckets = [r[0] for r in conn.execute("SELECT bucket FROM uptime_rollup")]
    assert old not in buckets and now_bucket - 3600 in buckets


def test_delete_target_cleans_rollups(temp_db):
    db.upsert_target({"name": "r1", "type": "ping", "address": "1.1.1.1"})
    now_bucket = int(time.time() // 3600) * 3600
    with db.get_conn() as conn:
        conn.execute("INSERT INTO uptime_rollup(target,bucket,samples,up_samples) VALUES(?,?,?,?)", ("r1", now_bucket - 3600, 5, 5))
    db.delete_target("r1")
    with db.get_conn() as conn:
        assert conn.execute("SELECT COUNT(*) FROM uptime_rollup WHERE target='r1'").fetchone()[0] == 0


def test_sla_target_runtime_override(temp_db):
    assert runtime.get_runtime()["sla_target_pct"] == settings.sla_target_pct
    db.set_settings_overrides({"sla_target_pct": 99.5})
    assert runtime.get_runtime()["sla_target_pct"] == 99.5
