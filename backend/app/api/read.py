"""Read endpoints for the dashboard (public, read-only, paginated).

The dashboard mostly reads Supabase directly; these endpoints expose the same
data through the API (spec §7.2). Filters are validated before they reach PostgREST.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Path, Query, Request

from ..services.store import StoreError
from .errors import ApiError

router = APIRouter(prefix="/api/v1", tags=["dashboard"])

EVENT_ID = r"^[A-Za-z0-9_\-]{8,64}$"
PATH_FILTER = r"^[A-Za-z0-9/._\-]{1,100}$"
BUCKETS = {"5m": "5 minutes", "15m": "15 minutes", "1h": "1 hour", "6h": "6 hours", "1d": "1 day"}


def _store(request: Request):
    if not request.app.state.read_bucket.allow():
        raise ApiError(429, "rate limit exceeded")
    store = request.app.state.store
    if store is None:
        raise ApiError(503, "database unavailable")
    return store


def _period(start: datetime | None, end: datetime | None) -> tuple[datetime, datetime]:
    end = (end or datetime.now(timezone.utc)).astimezone(timezone.utc)
    start = (start or end - timedelta(hours=24)).astimezone(timezone.utc)
    if start >= end:
        raise ApiError(422, "'from' must be before 'to'")
    if end - start > timedelta(days=90):
        raise ApiError(422, "period is limited to 90 days")
    return start, end


@router.get("/events")
async def list_events(
    request: Request,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0, le=100_000),
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] | None = None,
    label: Literal["normal", "anomalous"] | None = None,
    risk: Literal["low", "medium", "high"] | None = None,
    status_code: int | None = Query(None, ge=100, le=599),
    path: str | None = Query(None, pattern=PATH_FILTER, description="substring match"),
    start: datetime | None = Query(None, alias="from"),
    end: datetime | None = Query(None, alias="to"),
):
    store = _store(request)
    params: list[tuple[str, str]] = [
        ("select", "*"), ("order", "observed_at.desc"), ("limit", str(limit)), ("offset", str(offset)),
    ]
    if method:
        params.append(("method", f"eq.{method}"))
    if label:
        params.append(("predicted_label", f"eq.{label}"))
    if risk:
        params.append(("risk_level", f"eq.{risk}"))
    if status_code is not None:
        params.append(("status_code", f"eq.{status_code}"))
    if path:
        params.append(("path", f"ilike.*{path}*"))
    if start:
        params.append(("observed_at", f"gte.{start.astimezone(timezone.utc).isoformat()}"))
    if end:
        params.append(("observed_at", f"lt.{end.astimezone(timezone.utc).isoformat()}"))
    try:
        items, total = await store.select("v_events", params, count=True)
    except StoreError:
        raise ApiError(503, "database unavailable") from None
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.get("/events/{event_id}")
async def get_event(request: Request, event_id: str = Path(pattern=EVENT_ID)):
    store = _store(request)
    try:
        items, _ = await store.select("v_events", [("select", "*"), ("event_id", f"eq.{event_id}"), ("limit", "1")])
    except StoreError:
        raise ApiError(503, "database unavailable") from None
    if not items:
        raise ApiError(404, "event not found")
    return items[0]


@router.get("/alerts")
async def list_alerts(
    request: Request,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0, le=100_000),
    status: Literal["open", "reviewing", "resolved", "dismissed"] | None = None,
    severity: Literal["medium", "high"] | None = None,
):
    store = _store(request)
    params = [("select", "*"), ("order", "created_at.desc"), ("limit", str(limit)), ("offset", str(offset))]
    if status:
        params.append(("status", f"eq.{status}"))
    if severity:
        params.append(("severity", f"eq.{severity}"))
    try:
        items, total = await store.select("v_alerts", params, count=True)
    except StoreError:
        raise ApiError(503, "database unavailable") from None
    return {"items": items, "total": total, "limit": limit, "offset": offset}


async def _analytics(request: Request, start, end, bucket: str) -> dict:
    store = _store(request)
    start, end = _period(start, end)
    try:
        return await store.rpc(
            "dashboard_analytics", {"p_from": start.isoformat(), "p_to": end.isoformat(), "p_bucket": BUCKETS[bucket]}
        )
    except StoreError:
        raise ApiError(503, "database unavailable") from None


@router.get("/analytics/summary")
async def analytics_summary(
    request: Request,
    start: datetime | None = Query(None, alias="from"),
    end: datetime | None = Query(None, alias="to"),
):
    data = await _analytics(request, start, end, "1h")
    return {k: data.get(k) for k in ("period", "summary", "methods", "statuses", "labels", "risk_levels",
                                    "attack_tags", "top_paths", "top_suspicious_paths")}


@router.get("/analytics/timeline")
async def analytics_timeline(
    request: Request,
    start: datetime | None = Query(None, alias="from"),
    end: datetime | None = Query(None, alias="to"),
    bucket: Literal["5m", "15m", "1h", "6h", "1d"] = "1h",
):
    data = await _analytics(request, start, end, bucket)
    return {"period": data.get("period"), "timeline": data.get("timeline")}


@router.get("/model/info", tags=["model"])
async def model_info(request: Request):
    model = request.app.state.model
    if model is None:
        raise ApiError(503, "model unavailable")
    return model.public_info()
