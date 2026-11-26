"""Runtime settings, read from the environment (host/.env is loaded automatically)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parent.parent


def _env(name: str, default: str | None = None) -> str:
    value = os.environ.get(name, default)
    if value is None:
        raise RuntimeError(f"Missing setting {name} (set it in host/.env or the environment)")
    return value


@dataclass(frozen=True)
class Settings:
    es_url: str
    es_user: str
    es_password: str
    pg_dsn: str
    models_dir: Path
    resolver_ip: str
    # Correlation / alerting
    window_seconds: int = 60
    incident_merge_minutes: int = 15
    alert_min_severity: str = "high"
    webhook_url: str | None = None
    telegram_token: str | None = None
    telegram_chat_id: str | None = None
    lab_cidrs: tuple[str, ...] = field(default=("10.10.10.0/24",))


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    load_dotenv(REPO_ROOT / "host" / ".env", override=False)
    pg = (
        f"postgresql://{_env('POSTGRES_USER', 'sentinel')}:{_env('POSTGRES_PASSWORD')}"
        f"@{_env('POSTGRES_HOST', '127.0.0.1')}:{_env('POSTGRES_HOST_PORT', '5433')}"
        f"/{_env('POSTGRES_DB', 'sentinel')}"
    )
    return Settings(
        es_url=_env("SENTINEL_ES_URL", "http://127.0.0.1:9200"),
        es_user=_env("SENTINEL_ES_USER", "sentinel_app"),
        es_password=_env("SENTINEL_APP_PASSWORD"),
        pg_dsn=_env("SENTINEL_PG_DSN", pg),
        models_dir=Path(_env("SENTINEL_MODELS_DIR", str(REPO_ROOT / "models"))),
        resolver_ip=_env("SENTINEL_RESOLVER_IP", "10.10.10.10"),
        window_seconds=int(_env("SENTINEL_WINDOW_SECONDS", "60")),
        incident_merge_minutes=int(_env("SENTINEL_INCIDENT_MERGE_MINUTES", "15")),
        alert_min_severity=_env("SENTINEL_ALERT_MIN_SEVERITY", "high"),
        webhook_url=os.environ.get("SENTINEL_WEBHOOK_URL") or None,
        telegram_token=os.environ.get("SENTINEL_TELEGRAM_TOKEN") or None,
        telegram_chat_id=os.environ.get("SENTINEL_TELEGRAM_CHAT_ID") or None,
    )
