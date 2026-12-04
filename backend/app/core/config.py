"""Runtime configuration from environment variables (Railway variables in production)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[2]


def _list(value: str | None) -> list[str]:
    return [v.strip().rstrip("/") for v in (value or "").split(",") if v.strip()]


@dataclass(frozen=True)
class Settings:
    supabase_url: str = ""
    supabase_service_role_key: str = field(default="", repr=False)
    ingest_secret: str = field(default="", repr=False)
    website_slug: str = "minishop"
    allowed_origins: list[str] = field(default_factory=list)
    model_dir: Path = BACKEND_DIR / "artifacts"
    max_body_bytes: int = 8 * 1024
    max_clock_skew_s: int = 300
    ingest_rate_per_minute: int = 1200
    read_rate_per_minute: int = 600
    db_timeout_s: float = 5.0

    @classmethod
    def from_env(cls) -> "Settings":
        model_dir = Path(os.getenv("MODEL_DIR", "artifacts"))
        if not model_dir.is_absolute():
            model_dir = BACKEND_DIR / model_dir
        return cls(
            supabase_url=os.getenv("SUPABASE_URL", "").rstrip("/"),
            supabase_service_role_key=os.getenv("SUPABASE_SERVICE_ROLE_KEY", ""),
            ingest_secret=os.getenv("SENTINEL_INGEST_SECRET", ""),
            website_slug=os.getenv("SENTINEL_WEBSITE_SLUG", "minishop"),
            allowed_origins=_list(os.getenv("ALLOWED_ORIGINS")),
            model_dir=model_dir,
            ingest_rate_per_minute=int(os.getenv("INGEST_RATE_PER_MINUTE", "1200")),
            read_rate_per_minute=int(os.getenv("READ_RATE_PER_MINUTE", "600")),
        )

    @property
    def ingestion_configured(self) -> bool:
        return len(self.ingest_secret) >= 32

    @property
    def database_configured(self) -> bool:
        return bool(self.supabase_url and self.supabase_service_role_key)
