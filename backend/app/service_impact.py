"""Store operator-defined service ownership and target dependencies."""
import sqlite3

from . import database as db


def _catalog(conn) -> list[dict]:
    dependencies: dict[int, list[str]] = {}
    for row in conn.execute("SELECT service_id,target FROM service_dependencies ORDER BY target"):
        dependencies.setdefault(row["service_id"], []).append(row["target"])
    return [{**dict(row), "targets": dependencies.get(row["id"], [])}
            for row in conn.execute("SELECT * FROM service_catalog ORDER BY archived,name COLLATE NOCASE")]


def get() -> list[dict]:
    with db.get_conn() as conn:
        conn.execute("BEGIN")
        return _catalog(conn)


def save(service_id: int | None, name: str, owner: str, targets: list[str]) -> list[dict]:
    name = name.strip()
    targets = sorted(set(targets))
    if not name or not targets:
        raise ValueError("Enter a service name and choose at least one monitored target.")
    with db.get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        available = {row["name"] for row in conn.execute("SELECT name FROM targets")}
        existing = {row["target"] for row in conn.execute(
            "SELECT target FROM service_dependencies WHERE service_id=?", (service_id,),
        )}
        if set(targets) - available - existing:
            raise ValueError("A selected target is no longer available.")
        try:
            if service_id is None:
                service_id = conn.execute("INSERT INTO service_catalog(name,owner) VALUES(?,?)",
                                          (name, owner.strip())).lastrowid
            elif not conn.execute("UPDATE service_catalog SET name=?,owner=? WHERE id=?",
                                  (name, owner.strip(), service_id)).rowcount:
                raise LookupError("Service not found.")
        except sqlite3.IntegrityError as exc:
            raise ValueError("A service with this name already exists.") from exc
        conn.execute("DELETE FROM service_dependencies WHERE service_id=?", (service_id,))
        conn.executemany("INSERT INTO service_dependencies VALUES(?,?)",
                         ((service_id, target) for target in targets))
        return _catalog(conn)


def set_archived(service_id: int, archived: bool) -> list[dict]:
    with db.get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if not conn.execute("UPDATE service_catalog SET archived=? WHERE id=?", (archived, service_id)).rowcount:
            raise LookupError("Service not found.")
        return _catalog(conn)
