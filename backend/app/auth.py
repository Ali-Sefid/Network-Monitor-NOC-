"""Local accounts and revocable browser sessions, separate from workspace data."""

import argparse
import getpass
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import time
from collections import deque
from contextlib import contextmanager
from pathlib import Path
from threading import BoundedSemaphore, Lock
from typing import Literal

from .config import settings


Role = Literal["admin", "operator", "viewer"]
SESSION_SECONDS = 12 * 60 * 60
USERNAME = re.compile(r"[a-z0-9][a-z0-9._-]{2,39}")
TOKEN = re.compile(r"[0-9a-f]{64}")
SETUP_CODE = re.compile(r"[0-9a-f]{32}")
_HASH_SLOTS = BoundedSemaphore(2)
_USER_COLUMNS = "id, username, role, enabled, created_at"
_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('admin', 'operator', 'viewer')),
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS first_setup (
    id INTEGER PRIMARY KEY CHECK(id=1),
    code TEXT NOT NULL
);
"""


class AuthError(ValueError):
    pass


class AuthConflict(AuthError):
    pass


class LoginLimited(AuthError):
    pass


def _username(raw: str) -> str:
    value = raw.strip().lower()
    if not USERNAME.fullmatch(value):
        raise AuthError("Use 3–40 letters, numbers, dots, underscores, or hyphens for the username.")
    return value


def _password(raw: str) -> None:
    if not 12 <= len(raw) <= 256:
        raise AuthError("Use a password of 12–256 characters.")


def _derive(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=2**15, r=8, p=3, dklen=32, maxmem=64 * 1024 * 1024,
    )


def _hash(password: str) -> str:
    _password(password)
    salt = secrets.token_bytes(16)
    with _HASH_SLOTS:
        return salt.hex() + ":" + _derive(password, salt).hex()


def _matches(password: str, stored: str | None) -> bool:
    # Do comparable work even when the account does not exist.
    salt, expected = stored.split(":", 1) if stored else ("00" * 16, "00" * 32)
    if not _HASH_SLOTS.acquire(blocking=False):
        raise LoginLimited("Too many sign-in attempts. Try again shortly.")
    try:
        matched = hmac.compare_digest(_derive(password, bytes.fromhex(salt)), bytes.fromhex(expected))
        return bool(stored) and matched
    finally:
        _HASH_SLOTS.release()


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def account_path(original_db: str) -> Path:
    original = Path(original_db)
    return original.with_name(original.name + ".accounts.db")


def _public(row: sqlite3.Row) -> dict:
    return {**dict(row), "enabled": bool(row["enabled"])}


class Accounts:
    def __init__(self, path: Path):
        self.path = path
        self.attempts: deque[tuple[float, str]] = deque()
        self.attempt_lock = Lock()

    @contextmanager
    def connect(self):
        conn = sqlite3.connect(self.path, timeout=5)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def initialize(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.close(os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        except FileExistsError:
            pass
        with self.connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(_SCHEMA)
            conn.execute(
                "INSERT OR IGNORE INTO first_setup SELECT 1, ? WHERE NOT EXISTS (SELECT 1 FROM users)",
                (secrets.token_hex(16),),
            )

    def setup_code(self) -> str | None:
        with self.connect() as conn:
            row = conn.execute("SELECT code FROM first_setup WHERE NOT EXISTS (SELECT 1 FROM users)").fetchone()
            return row["code"] if row else None

    def setup(self, code: str, password: str) -> tuple[dict, str]:
        def validate(expected: str | None) -> None:
            if expected is None:
                raise AuthConflict("Setup is complete. Sign in to Aurora NOC.")
            if not SETUP_CODE.fullmatch(code) or not hmac.compare_digest(code, expected):
                raise AuthError("The setup code is incorrect.")

        self._record_attempt("admin")
        validate(self.setup_code())
        encoded = _hash(password)
        token, now = secrets.token_hex(32), int(time.time())
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT code FROM first_setup WHERE NOT EXISTS (SELECT 1 FROM users)").fetchone()
            validate(row["code"] if row else None)
            user = self._insert_user(conn, "admin", encoded, "admin")
            conn.execute("INSERT INTO sessions VALUES(?,?,?)", (_digest(token), user["id"], now + SESSION_SECONDS))
        return user, token

    def users(self) -> list[dict]:
        with self.connect() as conn:
            return [_public(row) for row in conn.execute(f"SELECT {_USER_COLUMNS} FROM users ORDER BY username")]

    def create(self, username: str, password: str, role: Role) -> dict:
        name, encoded = _username(username), _hash(password)
        with self.connect() as conn:
            return self._insert_user(conn, name, encoded, role)

    @staticmethod
    def _insert_user(conn: sqlite3.Connection, name: str, encoded: str, role: Role) -> dict:
        try:
            row = conn.execute(
                f"INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?) RETURNING {_USER_COLUMNS}",
                (name, encoded, role, int(time.time())),
            ).fetchone()
        except sqlite3.IntegrityError as exc:
            raise AuthConflict("That username is already in use.") from exc
        conn.execute("DELETE FROM first_setup")
        return _public(row)

    def update(self, actor_id: int, user_id: int, role: Role, enabled: bool) -> dict:
        if actor_id == user_id:
            raise AuthConflict("You cannot change your own role or disable your own account.")
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            user = conn.execute("SELECT id, role, enabled FROM users WHERE id=?", (user_id,)).fetchone()
            if not user:
                raise LookupError("Account not found.")
            if user["role"] == "admin" and user["enabled"] and (role != "admin" or not enabled):
                count = conn.execute("SELECT count(*) FROM users WHERE role='admin' AND enabled=1").fetchone()[0]
                if count <= 1:
                    raise AuthConflict("Keep at least one enabled administrator.")
            row = conn.execute(
                f"UPDATE users SET role=?, enabled=? WHERE id=? RETURNING {_USER_COLUMNS}",
                (role, enabled, user_id),
            ).fetchone()
            if user["role"] != role or bool(user["enabled"]) != enabled:
                conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
            return _public(row)

    def reset_password(self, user_id: int, password: str, *, only_admin: bool = False) -> None:
        encoded = _hash(password)
        with self.connect() as conn:
            query = "UPDATE users SET password_hash=? WHERE id=?"
            if only_admin:
                query += " AND role='admin'"
            if not conn.execute(query, (encoded, user_id)).rowcount:
                raise LookupError("Account not found.")
            conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))

    def change_password(self, user_id: int, current: str, new: str) -> None:
        with self.connect() as conn:
            row = conn.execute("SELECT password_hash FROM users WHERE id=? AND enabled=1", (user_id,)).fetchone()
        if not row or not _matches(current, row["password_hash"]):
            raise AuthError("The current password is incorrect.")
        encoded = _hash(new)
        with self.connect() as conn:
            result = conn.execute(
                "UPDATE users SET password_hash=? WHERE id=? AND enabled=1 AND password_hash=?",
                (encoded, user_id, row["password_hash"]),
            )
            if not result.rowcount:
                raise AuthConflict("Account changed. Sign in again and retry.")
            conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))

    def _record_attempt(self, username: str) -> None:
        now = time.monotonic()
        with self.attempt_lock:
            while self.attempts and self.attempts[0][0] <= now - 60:
                self.attempts.popleft()
            if len(self.attempts) >= 30 or sum(name == username for _, name in self.attempts) >= 6:
                raise LoginLimited("Too many sign-in attempts. Try again in a minute.")
            self.attempts.append((now, username))

    def login(self, username: str, password: str, old_token: str | None = None) -> tuple[dict, str]:
        name = username.strip().lower()
        self._record_attempt(name)
        with self.connect() as conn:
            original = conn.execute("SELECT password_hash FROM users WHERE username=? AND enabled=1", (name,)).fetchone()
        if not _matches(password, original["password_hash"] if original else None):
            raise AuthError("Invalid username or password.")
        token, now = secrets.token_hex(32), int(time.time())
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                f"SELECT {_USER_COLUMNS} FROM users WHERE username=? AND enabled=1 AND password_hash=?",
                (name, original["password_hash"]),
            ).fetchone()
            if not row:
                raise AuthError("Invalid username or password.")
            conn.execute("DELETE FROM sessions WHERE expires_at<=?", (now,))
            if old_token and TOKEN.fullmatch(old_token):
                conn.execute("DELETE FROM sessions WHERE token_hash=?", (_digest(old_token),))
            conn.execute("INSERT INTO sessions VALUES(?,?,?)", (_digest(token), row["id"], now + SESSION_SECONDS))
        return _public(row), token

    def session_user(self, token: str | None) -> dict | None:
        if not token or not TOKEN.fullmatch(token):
            return None
        with self.connect() as conn:
            row = conn.execute(
                "SELECT u.id, u.username, u.role, u.enabled, u.created_at FROM users u "
                "JOIN sessions s ON s.user_id=u.id WHERE s.token_hash=? AND s.expires_at>? AND u.enabled=1",
                (_digest(token), int(time.time())),
            ).fetchone()
            return _public(row) if row else None

    def logout(self, token: str | None) -> None:
        if token and TOKEN.fullmatch(token):
            with self.connect() as conn:
                conn.execute("DELETE FROM sessions WHERE token_hash=?", (_digest(token),))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Manage local Aurora administrator accounts.")
    parser.add_argument("command", choices=["create-admin", "reset-admin-password", "setup-code"])
    parser.add_argument("username", nargs="?")
    args = parser.parse_args(argv)
    try:
        store = Accounts(account_path(settings.db_path))
        store.initialize()
        if args.command == "setup-code":
            if args.username is not None:
                parser.error("setup-code does not take a username")
            code = store.setup_code()
            if code is None:
                raise AuthConflict("Setup is complete. Sign in to Aurora NOC.")
            print(code)
            return 0
        if args.username is None:
            parser.error("supply an administrator username")
        name = _username(args.username)
        password = getpass.getpass("Password: ")
        if password != getpass.getpass("Confirm password: "):
            raise AuthError("Passwords do not match.")
        if args.command == "create-admin":
            store.create(name, password, "admin")
        else:
            admin = next((user for user in store.users() if user["username"] == name and user["role"] == "admin"), None)
            if not admin:
                raise LookupError("Administrator account not found.")
            store.reset_password(admin["id"], password, only_admin=True)
    except (AuthError, LookupError, OSError, sqlite3.Error) as exc:
        parser.exit(1, f"{exc}\n")
    print(f"Administrator account ready: {name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
