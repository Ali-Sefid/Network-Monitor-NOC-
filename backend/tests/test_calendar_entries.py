from fastapi.testclient import TestClient

from app import database as db
from app.config import settings
from app.main import app


def test_tci_subscription_requires_balance_date_and_can_be_archived(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "calendar.db"))
    db.init_db()
    client = TestClient(app)
    url = "/api/calendar/entries"
    payload = {"name": " Office fiber ", "provider": "TCI", "expires_on": "2027-01-15",
               "reset_on": "2027-01-01", "remaining_gb": 0, "low_gb": 5}
    assert client.post(url, json=payload).status_code == 422
    response = client.post(url, json={**payload, "checked_on": "2026-12-11"})
    assert response.status_code == 201
    row = response.json()
    assert row["name"] == "Office fiber" and row["remaining_gb"] == 0
    assert client.get(url).json() == [row]
    assert client.put(f"{url}/{row['id']}", json={**row, "archived": True}).json()["archived"]
    assert client.get(url).json()[0]["archived"]

    for category in ("vpn", "internal"):
        created = client.post(url, json={"name": category, "category": category, "expires_on": "2027-01-15"})
        assert created.status_code == 201 and created.json()["category"] == category

    with db.get_conn() as conn:
        conn.execute("INSERT INTO isp_subscriptions VALUES(?,?)", ("legacy", '{"name":"Old TCI","provider":"TCI"}'))
    assert next(row for row in client.get(url).json() if row["id"] == "legacy")["category"] == "internet"


def test_manual_subscription_details_and_pin_for_each_category(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "calendar.db"))
    db.init_db()
    client = TestClient(app)
    url = "/api/calendar/entries"
    for category in ("internet", "vpn", "internal"):
        payload = {"name": category, "category": category, "provider": "TCI" if category == "internet" else "Vendor",
                   "starts_on": "2026-12-01", "expires_on": "2027-01-15", "notes": "Renew annually"}
        assert client.post(url, json={**payload, "starts_on": "2027-01-16"}).status_code == 422
        response = client.post(url, json=payload)
        assert response.status_code == 201
        row = response.json()
        pin_url = f"{url}/{row['id']}/pin"
        assert client.patch(pin_url, json={"pinned": True}).json() == {**row, "pinned": True}
        assert client.patch(pin_url, json={"pinned": False}).json() == row
