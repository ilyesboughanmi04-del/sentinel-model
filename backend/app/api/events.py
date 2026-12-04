"""Ingestion endpoint (MiniShop -> Sentinel)."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Request, Response
from pydantic import ValidationError

from sentinel_features import FEATURE_SCHEMA_VERSION, telemetry_metrics

from ..core.security import SignatureError, verify_signature
from ..schemas.event import EventIn, IngestResponse, PredictionOut
from ..services.inference import Prediction
from ..services.store import StoreError, UnknownWebsiteError
from .errors import ApiError, safe_validation_details

log = logging.getLogger("sentinel.ingest")
router = APIRouter(prefix="/api/v1", tags=["ingestion"])

FAMILY_TITLES = {
    "sqli": "Suspected SQL injection",
    "xss": "Suspected cross-site scripting",
    "traversal": "Suspected path traversal",
    "cmd_injection": "Suspected command injection",
    "other": "Anomalous request",
}


async def read_limited_body(request: Request, limit: int) -> bytes:
    declared = request.headers.get("content-length")
    if declared is not None and (not declared.isdigit() or int(declared) > limit):
        raise ApiError(413, "payload too large")
    chunks, size = [], 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            raise ApiError(413, "payload too large")
        chunks.append(chunk)
    return b"".join(chunks)


def build_alert(event: EventIn, p: Prediction) -> dict | None:
    if p.label != "anomalous":
        return None
    title = f"{FAMILY_TITLES[p.attack_tag or 'other']} on {event.method} {event.path}"[:200]
    description = (
        f"Model {p.model_version} scored {p.anomaly_score:.3f} "
        f"(alert threshold {p.threshold:.3f}). "
        f"The attack family is a rule-based heuristic, not a model output. "
        f"A model prediction is not proof of malicious intent."
    )
    return {"severity": p.risk_level, "title": title, "description": description}


@router.post(
    "/events",
    status_code=201,
    response_model=IngestResponse,
    responses={200: {"description": "Duplicate event (already processed)"}, 400: {}, 401: {}, 413: {},
               422: {}, 429: {}, 503: {}},
)
async def ingest_event(request: Request, response: Response) -> IngestResponse:
    state = request.app.state
    settings = state.settings

    if not state.ingest_bucket.allow():
        raise ApiError(429, "rate limit exceeded")

    body = await read_limited_body(request, settings.max_body_bytes)

    try:
        verify_signature(
            settings.ingest_secret,
            request.headers.get("x-sentinel-timestamp"),
            request.headers.get("x-sentinel-signature"),
            body,
            settings.max_clock_skew_s,
        )
    except SignatureError as exc:
        log.warning("rejected ingestion: %s", exc)
        raise ApiError(401, "invalid or missing signature") from None

    try:
        event = EventIn.model_validate_json(body)
    except ValidationError as exc:
        if any(err.get("type") == "json_invalid" for err in exc.errors()):
            raise ApiError(400, "malformed JSON") from None
        raise ApiError(422, "invalid event", safe_validation_details(exc)) from None

    if state.model is None:
        raise ApiError(503, "model unavailable")
    if state.store is None:
        raise ApiError(503, "database unavailable")

    p = state.model.predict(event.path, event.query)

    db_event = {
        "event_id": event.event_id,
        "schema_version": event.schema_version,
        "source": event.source,
        "observed_at": event.timestamp.isoformat(),
        "method": event.method,
        "path": event.path,
        "query_redacted": event.query[:512],
        **telemetry_metrics(event.path, event.query),
        "request_body_size": event.request_body_size,
        "content_type_category": event.content_type_category,
        "status_code": event.status_code,
        "response_time_ms": event.response_time_ms,
        "features": p.features,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "attack_tag": p.attack_tag,
    }
    db_prediction = {
        "model_version": p.model_version,
        "predicted_label": p.label,
        "anomaly_score": p.anomaly_score,
        "confidence": p.confidence,
        "threshold": p.threshold,
        "risk_level": p.risk_level,
        "processing_time_ms": p.processing_time_ms,
    }

    try:
        result = await state.store.ingest(settings.website_slug, db_event, db_prediction, build_alert(event, p))
    except UnknownWebsiteError:
        raise ApiError(503, "website not registered") from None
    except StoreError:
        raise ApiError(503, "database unavailable") from None

    if result.get("status") == "duplicate":
        response.status_code = 200
        stored = result.get("prediction") or {}
        log.info("duplicate event %s", event.event_id)
        return IngestResponse(
            event_id=event.event_id,
            status="duplicate",
            prediction=PredictionOut(
                label=stored.get("label", p.label),
                confidence=stored.get("confidence", p.confidence),
                risk_level=stored.get("risk_level", p.risk_level),
                attack_tag=stored.get("attack_tag"),
                model_version=stored.get("model_version", p.model_version),
            ),
        )

    log.info("event %s %s %s -> %s (%.3f, %s) in %.2f ms", event.event_id, event.method, event.path[:80],
             p.label, p.anomaly_score, p.risk_level, p.processing_time_ms)
    return IngestResponse(
        event_id=event.event_id,
        status="processed",
        prediction=PredictionOut(
            label=p.label, confidence=p.confidence, risk_level=p.risk_level,
            attack_tag=p.attack_tag, model_version=p.model_version,
        ),
    )
