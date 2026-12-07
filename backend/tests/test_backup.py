import os
import sqlite3
import stat
from contextlib import closing

import pytest

from app import database as db
from app.backup import copy_database, main
from app.config import settings


def test_backup_and_restore_preserve_committed_wal_data(tmp_path, monkeypatch):
    source = tmp_path / "live.db"
    backup = tmp_path / "backup.db"
    restored = tmp_path / "restored.db"
    monkeypatch.setattr(settings, "db_path", str(source))
    db.init_db()

    graph = {"nodes": [{"id": "test", "inventory": {"site": "Lab"}}], "links": []}
    with closing(sqlite3.connect(source)) as writer:
        writer.execute("PRAGMA wal_autocheckpoint=0")
        writer.execute("SELECT COUNT(*) FROM targets").fetchone()
        db.upsert_target({"name": "local", "type": "host", "address": "localhost"})
        db.insert_sample("local", True, cpu=8.5)
        db.open_alert("local", "test", "Example alert")
        db.set_settings_overrides({"interval_seconds": 30})
        db.set_topology_graph(graph)
        baseline = db.insert_topology_baseline("Lab baseline", graph)
        assert source.with_name("live.db-wal").stat().st_size > 32
        assert main(["backup", str(backup)]) == 0
        # A later write on the live source must not change the backup.
        db.delete_target("local")

    assert main(["restore", str(backup), str(restored)]) == 0
    with closing(sqlite3.connect(restored)) as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone() == ("delete",)
    if os.name == "posix":
        assert stat.S_IMODE(backup.stat().st_mode) == 0o600
        assert stat.S_IMODE(restored.stat().st_mode) == 0o600
    assert {path.name for path in tmp_path.iterdir()} == {"live.db", "backup.db", "restored.db"}

    monkeypatch.setattr(settings, "db_path", str(restored))
    assert db.get_target("local")["type"] == "host"
    assert db.latest_monitored_samples()[0]["cpu"] == 8.5
    assert db.active_alerts()[0]["message"] == "Example alert"
    assert db.get_settings_overrides()["interval_seconds"] == 30
    assert db.get_topology_graph()["nodes"] == graph["nodes"]
    assert db.get_topology_baseline(baseline["id"])["graph"] == graph


@pytest.mark.parametrize("suffix", ["", "-wal", "-shm", "-journal"])
def test_copy_refuses_an_existing_destination_or_sidecar(tmp_path, suffix):
    existing = tmp_path / f"destination.db{suffix}"
    existing.write_bytes(b"keep")
    with pytest.raises(FileExistsError):
        copy_database(tmp_path / "source.db", tmp_path / "destination.db")
    assert existing.read_bytes() == b"keep"


@pytest.mark.parametrize("source_kind", ["missing", "corrupt", "unrelated"])
def test_invalid_source_leaves_no_output(tmp_path, source_kind):
    source = tmp_path / "source.db"
    if source_kind == "corrupt":
        source.write_bytes(b"not sqlite")
    elif source_kind == "unrelated":
        with closing(sqlite3.connect(source)) as conn:
            conn.execute("CREATE TABLE unrelated (id INTEGER)")
    output = tmp_path / "output.db"
    with pytest.raises(SystemExit) as exc:
        main(["restore", str(source), str(output)])
    assert exc.value.code == 1
    assert not output.exists()
    assert not list(tmp_path.glob(".aurora-backup-*"))
