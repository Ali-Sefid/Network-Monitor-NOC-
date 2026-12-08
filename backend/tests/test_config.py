from app.config import Settings


def test_default_cors_origins_support_both_local_dashboard_addresses(monkeypatch):
    monkeypatch.delenv("MONITOR_CORS_ORIGINS", raising=False)

    assert set(Settings(_env_file=None).cors_origins.split(",")) == {
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    }
