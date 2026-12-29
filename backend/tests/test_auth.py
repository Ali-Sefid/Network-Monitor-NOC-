from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from fastapi.testclient import TestClient

import pytest

from app import auth, database
from app.auth import Accounts, AuthConflict
from app.auth_api import COOKIE
from app.config import settings
from app.main import app


pytestmark = pytest.mark.auth_enabled
ORIGIN = "http://localhost:3000"
PASSWORD = "test-only initial password"
REPLACEMENT = "another test-only password"


@pytest.fixture
def fresh_accounts(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "monitor.db"))
    database.init_db()
    store = Accounts(auth.account_path(settings.db_path))
    store.initialize()
    monkeypatch.setattr(app.state, "accounts", store, raising=False)
    return store


@pytest.fixture
def accounts(fresh_accounts):
    fresh_accounts.create("alice", PASSWORD, "admin")
    return fresh_accounts


def browser():
    return TestClient(app, headers={"Origin": ORIGIN, "Sec-Fetch-Site": "same-origin"})


def login(client, username, password=PASSWORD):
    return client.post("/api/auth/login", json={"username": username, "password": password})


def test_first_setup_requires_code_and_signs_in_admin(fresh_accounts, capsys):
    client = browser()
    assert client.get("/api/auth/setup").json() == {"required": True}
    assert client.get("/api/targets").status_code == 401
    assert auth.main(["setup-code"]) == 0
    code = capsys.readouterr().out.strip()
    assert auth.SETUP_CODE.fullmatch(code)
    assert code not in client.get("/api/auth/setup").text

    payload = {"code": code, "password": PASSWORD}
    assert client.post("/api/auth/setup", json=payload, headers={"Origin": "https://example.test"}).status_code == 403
    assert client.post("/api/auth/setup", json={**payload, "code": "invalid-code"}).status_code == 422
    assert client.post("/api/auth/setup", json={**payload, "password": "short"}).status_code == 422
    response = client.post("/api/auth/setup", json=payload)
    assert response.status_code == 201
    assert response.json()["username"] == "admin" and response.json()["role"] == "admin"
    assert "httponly" in response.headers["set-cookie"].lower()
    assert client.get("/api/auth/users").status_code == 200
    assert browser().post("/api/auth/setup", json=payload).status_code == 409
    fresh_accounts.initialize()
    assert client.get("/api/auth/setup").json() == {"required": False}
    assert fresh_accounts.setup_code() is None


def test_concurrent_setup_consumes_code_once(fresh_accounts, monkeypatch):
    code = fresh_accounts.setup_code()
    barrier = Barrier(2, timeout=5)
    original_hash = auth._hash

    def hash_together(password):
        barrier.wait()
        return original_hash(password)

    monkeypatch.setattr(auth, "_hash", hash_together)

    def try_setup(password):
        try:
            fresh_accounts.setup(code, password)
        except AuthConflict:
            return False
        return True

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(try_setup, [PASSWORD, REPLACEMENT])) == [False, True]
    assert [user["username"] for user in fresh_accounts.users()] == ["admin"]
    assert fresh_accounts.setup_code() is None


def test_monitoring_requires_login_and_rejects_cross_origin_writes(accounts):
    client = browser()
    assert client.get("/api/health").status_code == 200
    assert client.get("/api/targets").status_code == 401
    assert client.get("/api/auth/users").status_code == 401
    assert client.get("/api/auth/setup").json() == {"required": False}
    assert login(client, "alice", "wrong").status_code == 401

    response = login(client, "alice")
    user = response.json()
    assert response.status_code == 200 and user["username"] == "alice" and user["role"] == "admin"
    assert "password_hash" not in user
    header = response.headers["set-cookie"].lower()
    assert "httponly" in header and "samesite=strict" in header
    token = response.cookies[COOKIE]
    with accounts.connect() as conn:
        assert conn.execute("SELECT token_hash FROM sessions").fetchone()[0] != token
    assert client.get("/api/targets").status_code == 200
    assert client.post("/api/auth/logout", headers={"Origin": "https://example.test"}).status_code == 403
    assert client.get("/api/auth/session").status_code == 200
    assert client.post("/api/auth/logout").status_code == 204
    assert browser().get("/api/targets", headers={"Cookie": f"{COOKIE}={token}"}).status_code == 401


def test_roles_and_revocation(accounts):
    admin = browser()
    admin_id = login(admin, "alice").json()["id"]
    response = admin.post("/api/auth/users", json={"username": "bob", "role": "viewer", "password": PASSWORD})
    assert response.status_code == 201
    user_id = response.json()["id"]
    viewer = browser()
    assert login(viewer, "bob").status_code == 200
    assert viewer.get("/api/topology").status_code == 200
    assert viewer.get("/api/auth/users").status_code == 403
    assert viewer.get("/api/workspace-backups").status_code == 403
    assert viewer.put("/api/topology", json={"nodes": [], "links": []}).status_code == 403
    assert admin.put(f"/api/auth/users/{admin_id}", json={"role": "viewer", "enabled": False}).status_code == 409

    assert admin.put(f"/api/auth/users/{user_id}", json={"role": "operator", "enabled": True}).status_code == 200
    assert viewer.get("/api/topology").status_code == 401
    assert login(viewer, "bob").status_code == 200
    assert viewer.put("/api/topology", json={"nodes": [], "links": []}).status_code == 200
    assert viewer.put("/api/notifications", json={}).status_code == 403
    assert admin.put(f"/api/auth/users/{user_id}/password", json={"password": REPLACEMENT}).status_code == 204
    assert viewer.get("/api/targets").status_code == 401
    assert login(viewer, "bob", REPLACEMENT).status_code == 200
    assert admin.put(f"/api/auth/users/{user_id}", json={"role": "operator", "enabled": False}).status_code == 200
    assert viewer.get("/api/targets").status_code == 401
    assert login(viewer, "bob", REPLACEMENT).status_code == 401


def test_password_validation_redacts_input_and_rate_limits(accounts, monkeypatch):
    monkeypatch.setattr(settings, "auth_secure_cookies", True)
    monkeypatch.setattr(settings, "cors_origins", "https://localhost")
    client = TestClient(app, base_url="https://localhost", headers={"Origin": "https://localhost"})
    assert "secure" in login(client, "alice").headers["set-cookie"].lower()
    rejected = client.post("/api/auth/users", json={"username": "bob", "role": "viewer", "password": "do-not-echo"})
    assert rejected.status_code == 422 and "do-not-echo" not in rejected.text
    for _ in range(6):
        assert login(client, "missing", "bogus").status_code == 401
    assert login(client, "missing", "bogus").status_code == 429
