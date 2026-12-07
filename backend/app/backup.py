"""Create and restore local Aurora NOC SQLite snapshots."""
import argparse
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic

from .config import settings


def _validate_snapshot(conn: sqlite3.Connection) -> None:
    if conn.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
        raise ValueError("The snapshot failed SQLite's integrity check.")
    tables = {name for (name,) in conn.execute(
        "SELECT name FROM sqlite_schema WHERE type = 'table'"
    )}
    if not {"targets", "samples", "alerts", "settings"} <= tables:
        raise ValueError("The source is not an Aurora NOC database.")
    # Read the core columns the app expects. Older databases may omit columns
    # such as targets.config and samples.extra, which startup migrations add.
    conn.execute("SELECT name, type, address FROM targets LIMIT 0")
    conn.execute("SELECT id, target, ts, up FROM samples LIMIT 0")
    conn.execute("SELECT id, target, ts, kind, message, active FROM alerts LIMIT 0")
    conn.execute("SELECT key, value FROM settings LIMIT 0")


def copy_database(source: Path, destination: Path) -> None:
    """Make a verified, standalone snapshot without replacing any existing file."""
    for suffix in ("", "-wal", "-shm", "-journal"):
        candidate = destination.with_name(destination.name + suffix)
        if candidate.exists() or candidate.is_symlink():
            raise FileExistsError(f"Destination is in use: {candidate}")

    def check_busy(status: int, _remaining: int, _total: int) -> None:
        if status in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED) and monotonic() > deadline:
            raise TimeoutError("The source database stayed busy. Try again after writes settle.")

    # The temporary file lives on the destination filesystem, so publication can
    # be atomic and cannot overwrite a file created by another process.
    with TemporaryDirectory(prefix=".aurora-backup-", dir=destination.parent) as temp:
        snapshot = Path(temp) / "snapshot.db"
        snapshot.touch(mode=0o600)
        uri = source.resolve().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as src, closing(sqlite3.connect(snapshot)) as dst:
            src.execute("PRAGMA trusted_schema=OFF")
            dst.execute("PRAGMA trusted_schema=OFF")
            deadline = monotonic() + 10
            src.backup(dst, progress=check_busy, sleep=0.1)
            _validate_snapshot(dst)
            if dst.execute("PRAGMA journal_mode=DELETE").fetchone() != ("delete",):
                raise ValueError("Could not finalize the snapshot as a standalone SQLite file.")
        os.link(snapshot, destination)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    backup = commands.add_parser("backup", help="Snapshot the current database, including committed WAL data.")
    backup.add_argument("destination", type=Path, help="New backup .db file")
    backup.add_argument("--db", type=Path, default=Path(settings.db_path), help="Source database override")
    restore = commands.add_parser("restore", help="Verify and restore a backup to a new database file.")
    restore.add_argument("source", type=Path, help="Trusted backup .db file")
    restore.add_argument("destination", type=Path, help="New database .db file")
    args = parser.parse_args(argv)
    try:
        copy_database(args.db if args.command == "backup" else args.source, args.destination)
    except (OSError, sqlite3.Error, ValueError) as exc:
        parser.exit(1, f"{args.command}: {exc}\n")
    print(f"{'Backup saved' if args.command == 'backup' else 'Database restored'} to {args.destination}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
