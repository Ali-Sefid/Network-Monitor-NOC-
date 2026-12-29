"""Application settings, loaded from environment variables / .env."""
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="MONITOR_", env_file=".env", extra="ignore")

    db_path: str = str(Path(__file__).resolve().parent.parent / "data" / "monitor.db")
    targets_file: str = str(Path(__file__).resolve().parent.parent / "targets.toml")
    interval_seconds: int = 15
    # Must cover the dashboard's largest chart window (6h), or that window silently
    # shows less history than it promises.
    history_minutes: int = 360
    # Alert tuning
    down_after_samples: int = 3          # consecutive failures before a "down" alert
    latency_threshold_ms: float = 500.0  # alert if ping latency exceeds this
    # Uptime / SLA reporting
    sla_target_pct: float = 99.9         # availability goal each target is measured against
    uptime_retention_days: int = 90      # how long hourly uptime rollups are kept
    # SNMP defaults (override per-target in targets.toml; keep community read-only)
    snmp_community: str = "public"
    snmp_port: int = 161
    mndp_enabled: bool = True
    # --- Alert delivery channels ("alerting that reaches you") ---
    # Secrets live in env / .env (never in the repo). The in-app editor stores
    # config in the local DB and treats secret fields as write-only.
    notify_on_recovery: bool = True       # also push a message when a target recovers
    alert_webhook_url: str = ""           # generic webhook (legacy; maps to the webhook channel)
    telegram_bot_token: str = ""          # @BotFather token
    telegram_chat_id: str = ""            # user / group chat id
    slack_webhook_url: str = ""           # Slack incoming-webhook URL
    ntfy_server: str = "https://ntfy.sh"  # ntfy server (self-host or ntfy.sh)
    ntfy_topic: str = ""                  # ntfy topic (subscribe to it in the app)
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_use_tls: bool = True
    smtp_to: str = ""                     # recipient address
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"
    auth_secure_cookies: bool = False  # Enable when serving the dashboard over HTTPS.
    # Each explicitly enrolled reporting location has a separate write-only token.
    probe_tokens: dict[str, str] = {}


settings = Settings()
