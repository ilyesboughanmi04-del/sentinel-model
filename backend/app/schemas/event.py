"""Event contract v1.0 (PLAN.md §4). Anything else is rejected."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

SUPPORTED_SCHEMA_VERSIONS = ("1.0",)

Method = Literal["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
ContentTypeCategory = Literal["none", "json", "form", "multipart", "text", "other"]


class EventIn(BaseModel):
    # extra="forbid": MiniShop cannot smuggle a prediction, a website identity or
    # any other field into the trusted pipeline.
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)

    schema_version: str = Field(max_length=16)
    event_id: str = Field(min_length=8, max_length=64, pattern=r"^[A-Za-z0-9_\-]+$")
    timestamp: datetime
    source: Literal["proxy", "route"]
    method: Method
    path: str = Field(min_length=1, max_length=1024)
    query: str = Field(default="", max_length=2048)
    request_body_size: int = Field(ge=0, le=10_000_000)
    content_type_category: ContentTypeCategory
    status_code: int | None = Field(default=None, ge=100, le=599)
    response_time_ms: float | None = Field(default=None, ge=0, le=600_000)

    @field_validator("schema_version")
    @classmethod
    def _supported_version(cls, v: str) -> str:
        if v not in SUPPORTED_SCHEMA_VERSIONS:
            raise ValueError(f"unsupported schema_version; supported: {', '.join(SUPPORTED_SCHEMA_VERSIONS)}")
        return v

    @field_validator("timestamp")
    @classmethod
    def _sane_timestamp(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("timestamp must include a timezone")
        v = v.astimezone(timezone.utc)
        now = datetime.now(timezone.utc)
        if v > now + timedelta(minutes=5) or v < now - timedelta(days=1):
            raise ValueError("timestamp outside accepted window")
        return v

    @field_validator("path")
    @classmethod
    def _absolute_path(cls, v: str) -> str:
        if not v.startswith("/"):
            raise ValueError("path must start with '/'")
        return v


class PredictionOut(BaseModel):
    label: Literal["normal", "anomalous"]
    confidence: float
    risk_level: Literal["low", "medium", "high"]
    attack_tag: str | None
    model_version: str


class IngestResponse(BaseModel):
    event_id: str
    status: Literal["processed", "duplicate"]
    prediction: PredictionOut
