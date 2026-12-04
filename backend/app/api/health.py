"""Liveness and readiness. Readiness reports only what was actually checked."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

router = APIRouter(tags=["health"])


@router.get("/health")
async def health(request: Request):
    model = request.app.state.model
    return {"status": "ok", "service": "sentinel-api", "model_version": model.version if model else None}


@router.get("/health/ready")
async def ready(request: Request):
    state = request.app.state
    store = state.store
    database_ok = await store.ping() if store is not None else False
    checks = {
        "model": {"ok": state.model is not None,
                  "detail": state.model.version if state.model else (state.model_error or "not loaded")},
        "database": {"ok": database_ok, "detail": "reachable" if database_ok else
                     ("not configured" if store is None else "unreachable")},
        "ingestion": {"ok": state.settings.ingestion_configured,
                      "detail": "secret configured" if state.settings.ingestion_configured
                      else "secret missing or shorter than 32 characters"},
    }
    ok = all(c["ok"] for c in checks.values())
    return JSONResponse(
        {"status": "ready" if ok else "not_ready", "checked_at": datetime.now(timezone.utc).isoformat(),
         "checks": checks},
        status_code=200 if ok else 503,
    )
