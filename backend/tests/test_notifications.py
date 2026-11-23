"""Tests for alert delivery channels (mocked HTTP/SMTP — no real network)."""
import ssl

import pytest

from app import alerts
from app import database as db
from app import notifications as n
from app.config import settings


@pytest.fixture()
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "notif.db"))
    # Ensure no env-configured channels leak into tests.
    for key in ("telegram_bot_token", "telegram_chat_id", "slack_webhook_url", "ntfy_topic",
                "smtp_host", "smtp_to", "alert_webhook_url"):
        monkeypatch.setattr(settings, key, "")
    db.init_db()
    alerts._fail_counts.clear()
    alerts._latency_opened_at.clear()
    yield
    alerts._fail_counts.clear()
    alerts._latency_opened_at.clear()


class FakeResponse:
    def __init__(self, status_code=200, text="ok"):
        self.status_code = status_code
        self.text = text


@pytest.fixture()
def capture_post(monkeypatch):
    calls = []

    def fake_post(url, **kwargs):
        calls.append({"url": url, **kwargs})
        return FakeResponse()

    monkeypatch.setattr(n.httpx, "post", fake_post)
    return calls


# --- config -----------------------------------------------------------------

def test_defaults_all_channels_present(temp_db):
    cfg = n.get_config()
    assert set(n.CHANNELS).issubset(cfg.keys())
    assert cfg["enabled"] is True
    for ch in n.CHANNELS:
        assert cfg[ch]["enabled"] is False
        for field in n.SECRETS.get(ch, ()):
            assert cfg[ch][field] == ""
            assert cfg[ch][f"{field}_set"] is False


def test_env_seeds_and_auto_enables(temp_db, monkeypatch):
    monkeypatch.setattr(settings, "telegram_bot_token", "TOK")
    monkeypatch.setattr(settings, "telegram_chat_id", "42")
    cfg = n.get_config(redact=False)
    assert cfg["telegram"]["enabled"] is True
    assert cfg["telegram"]["bot_token"] == "TOK"
    redacted = n.get_config()
    assert redacted["telegram"]["bot_token"] == ""
    assert redacted["telegram"]["bot_token_set"] is True


def test_save_config_write_only_secret(temp_db):
    n.save_config({"telegram": {"enabled": True, "bot_token": "secret-token", "chat_id": "99"}})
    # A later edit that leaves the token blank must keep the stored token.
    n.save_config({"telegram": {"enabled": True, "chat_id": "100", "bot_token": ""}})
    cfg = n.get_config(redact=False)
    assert cfg["telegram"]["bot_token"] == "secret-token"
    assert cfg["telegram"]["chat_id"] == "100"
    assert n.get_config()["telegram"]["bot_token_set"] is True


def test_save_config_strips_redaction_flags(temp_db):
    n.save_config({"webhook": {"enabled": True, "url": "http://sink", "url_set": True}})
    stored = db.get_notification_config()
    assert "url_set" not in stored["webhook"]
    assert stored["webhook"]["url"] == "http://sink"


def test_save_config_rejects_non_object(temp_db):
    with pytest.raises(ValueError):
        n.save_config(["not", "a", "dict"])


def test_ntfy_priority_sanitized(temp_db):
    cfg = n.save_config({"ntfy": {"enabled": True, "topic": "alerts", "priority": "bogus"}})
    assert cfg["ntfy"]["priority"] == "high"


# --- senders ----------------------------------------------------------------

def test_telegram_payload(temp_db, capture_post):
    ok, detail = n._send_telegram({"bot_token": "T", "chat_id": "5"}, "hello", "down", "r1")
    assert ok
    assert capture_post[0]["url"] == "https://api.telegram.org/botT/sendMessage"
    assert capture_post[0]["json"]["chat_id"] == "5"
    assert capture_post[0]["json"]["text"] == "hello"


def test_slack_payload(temp_db, capture_post):
    ok, _ = n._send_slack({"webhook_url": "http://slack"}, "hi", "down", "r1")
    assert ok
    assert capture_post[0]["url"] == "http://slack"
    assert capture_post[0]["json"] == {"text": "hi"}


def test_ntfy_payload(temp_db, capture_post):
    ok, _ = n._send_ntfy({"server": "https://ntfy.sh/", "topic": "noc", "priority": "urgent"},
                         "msg", "down", "r1")
    assert ok
    assert capture_post[0]["url"] == "https://ntfy.sh/noc"
    assert capture_post[0]["headers"]["Priority"] == "urgent"
    assert capture_post[0]["content"] == b"msg"


def test_ntfy_topic_is_percent_encoded(temp_db, capture_post):
    ok, _ = n._send_ntfy({"server": "https://ntfy.sh", "topic": "noc alerts/eu", "priority": "high"},
                         "msg", "down", "r1")
    assert ok
    assert capture_post[0]["url"] == "https://ntfy.sh/noc%20alerts%2Feu"


def test_webhook_payload(temp_db, capture_post):
    ok, _ = n._send_webhook({"url": "http://sink"}, "msg", "latency", "r1")
    assert ok
    body = capture_post[0]["json"]
    assert body["text"] == "msg" and body["kind"] == "latency" and body["target"] == "r1"


def test_http_error_is_caught(temp_db, monkeypatch):
    def boom(url, **kwargs):
        raise n.httpx.ConnectError("refused")

    monkeypatch.setattr(n.httpx, "post", boom)
    ok, detail = n._send_webhook({"url": "http://sink"}, "m", "down", "r1")
    assert ok is False
    assert "ConnectError" in detail


def test_non_2xx_is_failure(temp_db, monkeypatch):
    monkeypatch.setattr(n.httpx, "post", lambda url, **kw: FakeResponse(500, "boom"))
    ok, detail = n._send_slack({"webhook_url": "http://slack"}, "m", "down", "r1")
    assert ok is False
    assert "500" in detail


def test_a_failing_channel_never_logs_the_credential_it_quoted(temp_db, monkeypatch):
    """httpx names the offending URL in its error text, and the Telegram token and the
    Slack/webhook URLs *are* credentials — they must not reach notification_log."""
    token = "1234567:AA-very-secret-token"
    slack = "https://hooks.slack.com/services/T00000/B00000/zzzsecret"
    n.save_config({
        "enabled": True,
        "telegram": {"enabled": True, "bot_token": token, "chat_id": "42"},
        "slack": {"enabled": True, "webhook_url": slack},
    })

    def boom(url, **kwargs):
        raise n.httpx.ConnectError(f"[Errno 111] could not connect to {url}")

    monkeypatch.setattr(n.httpx, "post", boom)
    results = n.deliver("Router is DOWN", "down", "Router")
    by_channel = {r["channel"]: r for r in results}
    assert by_channel["telegram"]["ok"] is False and by_channel["slack"]["ok"] is False
    assert token not in by_channel["telegram"]["detail"] and "1234567:AA" not in by_channel["telegram"]["detail"]
    assert slack not in by_channel["slack"]["detail"]
    logged = str([row["detail"] for row in db.notification_log(50)])
    assert token not in logged and slack not in logged


def test_email_sender(temp_db, monkeypatch):
    sent = {}

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            sent["host"], sent["port"] = host, port

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def starttls(self, context=None):
            sent["tls"] = True
            sent["tls_context"] = context

        def login(self, user, password):
            sent["login"] = (user, password)

        def send_message(self, msg):
            sent["to"] = msg["To"]
            sent["subject"] = msg["Subject"]

    monkeypatch.setattr(n.smtplib, "SMTP", FakeSMTP)
    ok, detail = n._send_email({"host": "smtp.x", "port": 587, "username": "u", "password": "p",
                                "use_tls": True, "to": "me@x"}, "body", "down", "r1")
    assert ok and detail == "sent"
    assert sent["tls"] and sent["login"] == ("u", "p")
    assert sent["to"] == "me@x" and "DOWN" in sent["subject"]
    # STARTTLS must verify the server certificate, or the password is MITM-able.
    ctx = sent["tls_context"]
    assert ctx is not None and ctx.check_hostname is True
    assert ctx.verify_mode == ssl.CERT_REQUIRED


# --- dispatch ---------------------------------------------------------------

def test_deliver_routes_only_enabled_configured(temp_db, capture_post):
    n.save_config({"webhook": {"enabled": True, "url": "http://sink"},
                   "telegram": {"enabled": False, "bot_token": "T", "chat_id": "1"}})
    results = n.deliver("alert!", "down", "r1")
    assert [r["channel"] for r in results] == ["webhook"]
    assert results[0]["ok"] is True
    assert len(capture_post) == 1
    log = db.notification_log()
    assert len(log) == 1 and log[0]["channel"] == "webhook" and log[0]["ok"] == 1


def test_deliver_master_disabled(temp_db, capture_post):
    n.save_config({"enabled": False, "webhook": {"enabled": True, "url": "http://sink"}})
    assert n.deliver("alert!", "down", "r1") == []
    assert capture_post == []
    assert db.notification_log() == []


def test_deliver_enabled_but_unconfigured_logs_failure(temp_db, capture_post):
    n.save_config({"webhook": {"enabled": True, "url": ""}})
    results = n.deliver("alert!", "down", "r1")
    assert results[0]["ok"] is False
    assert "not configured" in results[0]["detail"]
    assert capture_post == []


def test_one_channel_failure_does_not_stop_others(temp_db, monkeypatch):
    n.save_config({"webhook": {"enabled": True, "url": "http://sink"},
                   "slack": {"enabled": True, "webhook_url": "http://slack"}})

    def selective(url, **kwargs):
        if "slack" in url:
            raise n.httpx.ConnectError("down")
        return FakeResponse()

    monkeypatch.setattr(n.httpx, "post", selective)
    results = n.deliver("alert!", "down", "r1")
    by_channel = {r["channel"]: r["ok"] for r in results}
    assert by_channel == {"slack": False, "webhook": True}


def test_notify_no_channels_does_not_submit(temp_db, monkeypatch):
    submitted = []
    monkeypatch.setattr(n._executor, "submit", lambda *a, **k: submitted.append(a))
    n.notify("alert!", "down", "r1")
    assert submitted == []


def test_notify_submits_when_enabled(temp_db, monkeypatch):
    submitted = []
    monkeypatch.setattr(n._executor, "submit", lambda *a, **k: submitted.append(a))
    n.save_config({"webhook": {"enabled": True, "url": "http://sink"}})
    n.notify("alert!", "down", "r1")
    assert len(submitted) == 1


def test_notify_recovery_gated(temp_db, monkeypatch):
    submitted = []
    monkeypatch.setattr(n._executor, "submit", lambda *a, **k: submitted.append(a))
    n.save_config({"notify_on_recovery": False, "webhook": {"enabled": True, "url": "http://sink"}})
    n.notify("back up", "recovery", "r1")
    assert submitted == []
    n.notify("down", "down", "r1")
    assert len(submitted) == 1


# --- test endpoint ----------------------------------------------------------

def test_send_test_unknown_channel(temp_db):
    with pytest.raises(ValueError):
        n.send_test("carrier-pigeon")


def test_send_test_unconfigured(temp_db):
    result = n.send_test("webhook")
    assert result["ok"] is False
    assert "not configured" in result["detail"]


def test_send_test_configured(temp_db, capture_post):
    n.save_config({"webhook": {"enabled": False, "url": "http://sink"}})
    result = n.send_test("webhook")  # works even though channel is disabled
    assert result["ok"] is True
    assert len(capture_post) == 1
    log = db.notification_log()
    assert log[0]["kind"] == "test"


# --- alert engine integration ----------------------------------------------

def _sample(target="r1", up=True, latency=10.0):
    return {"target": target, "up": up, "latency_ms": latency,
            "status_code": None, "cpu": None, "mem": None}


def test_down_then_recovery_notifies(temp_db, monkeypatch):
    calls = []
    monkeypatch.setattr(n, "notify", lambda msg, kind="info", target="": calls.append((kind, msg)))
    monkeypatch.setattr(settings, "down_after_samples", 3)
    for _ in range(3):
        alerts.evaluate(_sample(up=False))
    assert any(k == "down" for k, _ in calls)
    alerts.evaluate(_sample(up=True))
    assert any(k == "recovery" for k, _ in calls)


def test_latency_then_recovery_notifies(temp_db, monkeypatch):
    calls = []
    monkeypatch.setattr(n, "notify", lambda msg, kind="info", target="": calls.append((kind, msg)))
    monkeypatch.setattr(settings, "latency_threshold_ms", 500.0)
    alerts.evaluate(_sample(latency=900.0))
    assert any(k == "latency" for k, _ in calls)
    alerts.evaluate(_sample(latency=20.0))
    assert any(k == "recovery" for k, _ in calls)


def test_no_duplicate_down_notification(temp_db, monkeypatch):
    calls = []
    monkeypatch.setattr(n, "notify", lambda msg, kind="info", target="": calls.append(kind))
    monkeypatch.setattr(settings, "down_after_samples", 3)
    for _ in range(6):
        alerts.evaluate(_sample(up=False))
    assert calls.count("down") == 1  # fires once on transition, not every sample