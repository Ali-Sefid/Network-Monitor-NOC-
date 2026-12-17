import asyncio

import pytest
from fastapi.testclient import TestClient

from app import tci_browser
from app.main import app


def test_tci_parses_only_preview_fields():
    assert tci_browser.parse_preview("۲۵۸٫۹۸", "گیگابایت", "تاریخ پایان: ۱۴۰۵/۱۱/۰۲") == {
        "remaining_gb": 258.98, "persian_end_date": "1405/11/02",
    }
    assert tci_browser.parse_preview("0", "GB", "تاریخ پایان 1405/1/1")["remaining_gb"] == 0
    with pytest.raises(ValueError):
        tci_browser.parse_preview("49%", "GB", "تاریخ پایان: ۱۴۰۵/۱۱/۰۲")


def test_tci_rejects_other_origins_before_reading_any_field():
    class Page:
        url = "https://myftth.tci.ir.example/service/"

    with pytest.raises(ValueError, match="Sign in"):
        asyncio.run(tci_browser.read_preview(Page()))


def test_tci_preview_is_local_and_does_not_save(monkeypatch):
    async def preview(token):
        assert token == "x" * 32
        return {"remaining_gb": 5, "persian_end_date": "1405/11/02"}, None

    monkeypatch.setattr(tci_browser.portal, "preview", preview)
    client = TestClient(app, base_url="http://localhost:8000", client=("127.0.0.1", 50000))
    path = "/api/calendar/tci/preview"
    data = {"session": "x" * 32}
    assert client.post(path, json=data).status_code == 403
    result = client.post(path, json=data, headers={"Origin": "http://localhost:3000"})
    assert result.json() == {"remaining_gb": 5, "persian_end_date": "1405/11/02"}


def test_reader_requests_only_balance_unit_and_end_date():
    class Field:
        def __init__(self, value):
            self.value = value

        async def count(self):
            return 1

        async def inner_text(self, *, timeout):
            return self.value

    class Gauge(Field):
        def locator(self, selector):
            return Field({".gauge-value": "12.5", ".gauge-sub": "GB"}[selector])

    class Details:
        def get_by_text(self, pattern):
            assert pattern.search("تاریخ پایان: 1405/11/02")
            return Field("تاریخ پایان: 1405/11/02")

    class Page:
        url = tci_browser.PORTAL

        def locator(self, selector):
            return {".service-gauge-card.volume:visible": Gauge(None),
                    ".myRmDrSr-card:visible": Details()}[selector]

    assert asyncio.run(tci_browser.read_preview(Page())) == {
        "remaining_gb": 12.5, "persian_end_date": "1405/11/02",
    }


def test_daily_refresh_keeps_balance_and_notifies_once_after_expiry(tmp_path, monkeypatch):
    import json
    from app import database as db, tci_refresh
    from app.config import settings

    monkeypatch.setattr(settings, "db_path", str(tmp_path / "calendar.db"))
    db.init_db()
    entry = {"provider": "TCI", "name": "Fiber", "auto_refresh": True, "refresh_status": "current",
             "remaining_gb": 12, "expires_on": "2027-01-22", "checked_on": "2026-12-11",
             "last_refresh_attempt": 1}
    with db.get_conn() as conn:
        conn.execute("INSERT INTO isp_subscriptions VALUES(?,?)", ("test", json.dumps(entry)))
    notes = []
    monkeypatch.setattr(tci_refresh.notifications, "notify", lambda *args: notes.append(args))

    async def expired(_):
        raise tci_browser.SignInRequired()

    monkeypatch.setattr(tci_browser, "daily_preview", expired)
    asyncio.run(tci_refresh.refresh_due())
    asyncio.run(tci_refresh.refresh_due())
    result = tci_refresh.get_entry("test")
    assert result["refresh_status"] == "sign_in"
    assert result["remaining_gb"] == 12 and result["checked_on"] == "2026-12-11"
    assert len(notes) == 1


def test_daily_refresh_updates_once_and_preserves_preferences(tmp_path, monkeypatch):
    import json
    from app import database as db, tci_refresh
    from app.config import settings

    pytest.importorskip("jdatetime")
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "calendar.db"))
    db.init_db()
    entry = {"provider": "TCI", "name": "Fiber", "auto_refresh": True, "refresh_status": "current",
             "remaining_gb": 12, "last_refresh_attempt": 1, "pinned": True, "total_gb": 50}
    with db.get_conn() as conn:
        conn.execute("INSERT INTO isp_subscriptions VALUES(?,?)", ("test", json.dumps(entry)))
    reads = []

    async def read(entry_id):
        reads.append(entry_id)
        return {"remaining_gb": 0, "persian_end_date": "1405/11/02"}

    monkeypatch.setattr(tci_browser, "daily_preview", read)
    asyncio.run(tci_refresh.refresh_due())
    asyncio.run(tci_refresh.refresh_due())
    result = tci_refresh.get_entry("test")
    assert result["remaining_gb"] == 0 and result["expires_on"] == "2027-01-22"
    assert result["pinned"] and result["total_gb"] == 50 and reads == ["test"]
