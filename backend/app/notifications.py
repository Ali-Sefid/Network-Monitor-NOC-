"""Alert delivery — "alerting that reaches you".

The alert engine (alerts.py) decides *that* something happened; this module
decides *how the operator hears about it*. Each channel is independent and
opt-in. Delivery runs on a small thread pool so a slow SMTP/webhook call never
blocks the asyncio collector or the API.

Secrets (bot tokens, passwords, webhook URLs) come from env/.env or the local
DB. They are never returned to the browser in clear text: the API redacts them
and the editor treats them as write-only (blank = keep the stored value).
"""
import copy
import logging
import smtplib
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage
from urllib.parse import quote

import httpx

from . import database as db
from .config import settings

log = logging.getLogger("notifications")

CHANNELS = ("telegram", "slack", "ntfy", "email", "webhook")

# Fields that must never be echoed back to the browser in clear text.
SECRETS = {
    "telegram": {"bot_token"},
    "slack": {"webhook_url"},
    "email": {"password"},
    "webhook": {"url"},
}

DEFAULT_CONFIG = {
    "enabled": True,
    "notify_on_recovery": True,
    "telegram": {"enabled": False, "bot_token": "", "chat_id": ""},
    "slack": {"enabled": False, "webhook_url": ""},
    "ntfy": {"enabled": False, "server": "https://ntfy.sh", "topic": "", "priority": "high"},
    "email": {"enabled": False, "host": "", "port": 587, "username": "", "password": "",
              "use_tls": True, "to": ""},
    "webhook": {"enabled": False, "url": ""},
}

_executor = ThreadPoolExecutor(max_workers=3, thread_name_prefix="notify")


# --- config -----------------------------------------------------------------

def _base_config() -> dict:
    """Defaults seeded from environment variables (env-configured channels auto-enable)."""
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    cfg["notify_on_recovery"] = settings.notify_on_recovery
    cfg["telegram"]["bot_token"] = settings.telegram_bot_token
    cfg["telegram"]["chat_id"] = settings.telegram_chat_id
    cfg["telegram"]["enabled"] = bool(settings.telegram_bot_token and settings.telegram_chat_id)
    cfg["slack"]["webhook_url"] = settings.slack_webhook_url
    cfg["slack"]["enabled"] = bool(settings.slack_webhook_url)
    cfg["ntfy"]["server"] = settings.ntfy_server or "https://ntfy.sh"
    cfg["ntfy"]["topic"] = settings.ntfy_topic
    cfg["ntfy"]["enabled"] = bool(settings.ntfy_topic)
    cfg["email"].update(host=settings.smtp_host, port=settings.smtp_port, username=settings.smtp_username,
                        password=settings.smtp_password, use_tls=settings.smtp_use_tls, to=settings.smtp_to)
    cfg["email"]["enabled"] = bool(settings.smtp_host and settings.smtp_to)
    cfg["webhook"]["url"] = settings.alert_webhook_url
    cfg["webhook"]["enabled"] = bool(settings.alert_webhook_url)
    return cfg


def _merge(base: dict, override: dict) -> dict:
    """Recursively merge `override` into a copy of `base`, ignoring None values."""
    out = copy.deepcopy(base)
    for key, value in override.items():
        if value is None:
            continue
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def _effective_config() -> dict:
    cfg = _base_config()
    stored = db.get_notification_config()
    if stored:
        cfg = _merge(cfg, stored)
    return cfg


def _redact(cfg: dict) -> dict:
    out = copy.deepcopy(cfg)
    for channel, fields in SECRETS.items():
        for field in fields:
            value = out[channel].get(field, "")
            out[channel][f"{field}_set"] = bool(value)
            out[channel][field] = ""
    return out


def get_config(redact: bool = True) -> dict:
    cfg = _effective_config()
    return _redact(cfg) if redact else cfg


def save_config(incoming: dict) -> dict:
    """Merge an edit over the stored config. Secret fields are write-only:
    a blank/absent value keeps whatever is already stored."""
    if not isinstance(incoming, dict):
        raise ValueError("Configuration must be an object")
    current = _effective_config()
    # Strip read-only redaction flags the browser may echo back.
    cleaned = copy.deepcopy(incoming)
    for channel in CHANNELS:
        if isinstance(cleaned.get(channel), dict):
            for field in SECRETS.get(channel, ()):
                cleaned[channel].pop(f"{field}_set", None)
    merged = _merge(current, cleaned)
    # Write-only secrets: blank means "keep existing".
    for channel, fields in SECRETS.items():
        for field in fields:
            new_value = (incoming.get(channel) or {}).get(field) if isinstance(incoming.get(channel), dict) else None
            if new_value in (None, ""):
                merged[channel][field] = current[channel].get(field, "")
    merged["enabled"] = bool(merged.get("enabled", True))
    merged["notify_on_recovery"] = bool(merged.get("notify_on_recovery", True))
    for channel in CHANNELS:
        merged[channel]["enabled"] = bool(merged[channel].get("enabled", False))
    merged["email"]["port"] = int(merged["email"].get("port") or 587)
    if merged["ntfy"].get("priority") not in ("min", "low", "default", "high", "urgent"):
        merged["ntfy"]["priority"] = "high"
    db.set_notification_config(merged)
    return _redact(merged)


def _is_configured(channel: str, c: dict) -> bool:
    if channel == "telegram":
        return bool(c.get("bot_token") and c.get("chat_id"))
    if channel == "slack":
        return bool(c.get("webhook_url"))
    if channel == "ntfy":
        return bool(c.get("topic"))
    if channel == "email":
        return bool(c.get("host") and c.get("to"))
    if channel == "webhook":
        return bool(c.get("url"))
    return False


# --- channel senders (each returns (ok, detail)) ----------------------------

def _post(url: str, **kwargs) -> tuple[bool, str]:
    try:
        resp = httpx.post(url, timeout=8, trust_env=False, **kwargs)
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        return False, f"{type(exc).__name__}: {exc}"
    if 200 <= resp.status_code < 300:
        return True, f"HTTP {resp.status_code}"
    return False, f"HTTP {resp.status_code}: {resp.text[:160]}"


def _send_telegram(c: dict, message: str, kind: str, target: str) -> tuple[bool, str]:
    url = f"https://api.telegram.org/bot{c['bot_token']}/sendMessage"
    return _post(url, json={"chat_id": c["chat_id"], "text": message, "disable_web_page_preview": True})


def _send_slack(c: dict, message: str, kind: str, target: str) -> tuple[bool, str]:
    return _post(c["webhook_url"], json={"text": message})


def _send_ntfy(c: dict, message: str, kind: str, target: str) -> tuple[bool, str]:
    server = (c.get("server") or "https://ntfy.sh").rstrip("/")
    url = f"{server}/{quote(str(c['topic']).strip(), safe='')}"
    headers = {"Title": f"Aurora NOC · {kind}", "Priority": c.get("priority", "high"), "Tags": "rotating_light"}
    return _post(url, content=message.encode("utf-8"), headers=headers)


def _send_webhook(c: dict, message: str, kind: str, target: str) -> tuple[bool, str]:
    payload = {"text": message, "message": message, "kind": kind, "target": target, "ts": time.time()}
    return _post(c["url"], json=payload)


def _send_email(c: dict, message: str, kind: str, target: str) -> tuple[bool, str]:
    msg = EmailMessage()
    sender = c.get("username") or c.get("to")
    msg["From"] = sender
    msg["To"] = c["to"]
    msg["Subject"] = f"[Aurora NOC] {kind.upper()}: {target or 'notification'}"
    msg.set_content(message)
    try:
        with smtplib.SMTP(c["host"], int(c.get("port") or 587), timeout=10) as smtp:
            if c.get("use_tls", True):
                # smtplib's default context does not verify certificates, which
                # would hand the SMTP password to any man-in-the-middle.
                smtp.starttls(context=ssl.create_default_context())
            if c.get("username"):
                smtp.login(c["username"], c.get("password", ""))
            smtp.send_message(msg)
        return True, "sent"
    except (smtplib.SMTPException, OSError) as exc:
        return False, f"{type(exc).__name__}: {exc}"


SENDERS = {
    "telegram": _send_telegram,
    "slack": _send_slack,
    "ntfy": _send_ntfy,
    "email": _send_email,
    "webhook": _send_webhook,
}


def _scrub(detail: str, channel: str, c: dict) -> str:
    """Keep credentials out of the delivery log.

    httpx quotes the offending URL in its own error text, and for Telegram the token is
    inside that URL while the Slack and webhook URLs *are* the credential. A mistyped
    value would otherwise be written to notification_log, the app log and
    GET /notifications — the one place this module's write-only rule is easy to break by
    accident.
    """
    out = str(detail)
    for field in sorted(SECRETS.get(channel, ())):
        value = str(c.get(field) or "")
        if len(value) >= 6:
            out = out.replace(value, "***")
    return out


# --- dispatch ---------------------------------------------------------------

def deliver(message: str, kind: str = "info", target: str = "") -> list[dict]:
    """Send to every enabled+configured channel and log each attempt (blocking)."""
    cfg = _effective_config()
    results = []
    if not cfg.get("enabled", True):
        return results
    for channel in CHANNELS:
        c = cfg[channel]
        if not c.get("enabled"):
            continue
        if not _is_configured(channel, c):
            ok, detail = False, "channel enabled but not configured"
        else:
            try:
                ok, detail = SENDERS[channel](c, message, kind, target)
            except Exception as exc:  # never let one channel crash the rest
                ok, detail = False, f"{type(exc).__name__}: {exc}"
        detail = _scrub(detail, channel, c)
        db.log_notification(channel, target, kind, message, ok, detail)
        results.append({"channel": channel, "ok": ok, "detail": detail})
        if not ok:
            log.warning("Notification via %s failed: %s", channel, detail)
    return results


def _safe_deliver(message: str, kind: str, target: str) -> None:
    try:
        deliver(message, kind, target)
    except Exception:
        log.exception("Notification dispatch failed")


def notify(message: str, kind: str = "info", target: str = "") -> None:
    """Non-blocking entry point used by the alert engine. Returns immediately;
    actual delivery happens on the thread pool."""
    cfg = _effective_config()
    if not cfg.get("enabled", True):
        return
    if kind == "recovery" and not cfg.get("notify_on_recovery", True):
        return
    if not any(cfg[ch].get("enabled") for ch in CHANNELS):
        return
    if target and db.in_maintenance(target):
        return
    _executor.submit(_safe_deliver, message, kind, target)


def send_test(channel: str) -> dict:
    """Send a one-off test message to a single channel (ignores enable flags)."""
    if channel not in SENDERS:
        raise ValueError(f"Unknown channel '{channel}'")
    cfg = _effective_config()
    c = cfg[channel]
    message = "🔔 Test alert from Aurora NOC — if you can read this, delivery works."
    if not _is_configured(channel, c):
        ok, detail = False, "Channel is not configured yet — fill in its settings first."
    else:
        try:
            ok, detail = SENDERS[channel](c, message, "test", "test")
        except Exception as exc:
            ok, detail = False, f"{type(exc).__name__}: {exc}"
    detail = _scrub(detail, channel, c)
    db.log_notification(channel, "test", "test", message, ok, detail)
    return {"channel": channel, "ok": ok, "detail": detail}


def shutdown() -> None:
    # Wait for the queue: an alert raised seconds before a restart should still reach
    # Telegram. Dropping it silently is the one failure mode an operator never sees.
    _executor.shutdown(wait=True)
