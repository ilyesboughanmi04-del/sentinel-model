# Sentinel API

FastAPI service on Railway. Interactive OpenAPI docs: `https://<api-domain>/docs`.

## Endpoints

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/health` | none | Liveness, returns the loaded model version |
| GET | `/health/ready` | none | Model, database and ingestion-secret checks; `503` if any fails |
| POST | `/api/v1/events` | HMAC | Ingest, classify and store one MiniShop event |
| GET | `/api/v1/events` | none (read-only) | Paginated events with filters |
| GET | `/api/v1/events/{event_id}` | none | One event with its prediction |
| GET | `/api/v1/alerts` | none | Paginated alerts (`status`, `severity`) |
| GET | `/api/v1/analytics/summary` | none | Totals and distributions for a period |
| GET | `/api/v1/analytics/timeline` | none | Time series (`bucket` = 5m, 15m, 1h, 6h, 1d) |
| GET | `/api/v1/model/info` | none | Model metadata, thresholds, evaluation metrics |

The read endpoints are public because the dashboard is public and read-only (PLAN.md §1). They
are rate-limited, and CORS allows only the origins in `ALLOWED_ORIGINS`.

## Ingestion

`POST /api/v1/events` with a JSON body (event contract 1.0) and these headers:

```
Content-Type: application/json
X-Sentinel-Timestamp: <unix seconds>
X-Sentinel-Signature: <hex HMAC-SHA256(SENTINEL_INGEST_SECRET, timestamp + "." + raw body)>
```

```json
{
  "schema_version": "1.0",
  "event_id": "0b6f3c1e-7d2a-4c55-9a51-1c7f0e9b2d10",
  "timestamp": "2026-12-04T10:30:00Z",
  "source": "route",
  "method": "GET",
  "path": "/api/search",
  "query": "q=phone",
  "request_body_size": 0,
  "content_type_category": "none",
  "status_code": 200,
  "response_time_ms": 85.2
}
```

Response `201` (new event) or `200` (duplicate `event_id`, returns the stored prediction):

```json
{
  "event_id": "0b6f3c1e-7d2a-4c55-9a51-1c7f0e9b2d10",
  "status": "processed",
  "prediction": {
    "label": "normal",
    "confidence": 0.67,
    "risk_level": "low",
    "attack_tag": null,
    "model_version": "sentinel-hgb-1.0.0"
  }
}
```

The order of checks is: rate limit → body size → signature → JSON → schema → model and database.

| Status | Meaning |
|---|---|
| 201 / 200 | processed / duplicate |
| 400 | malformed JSON |
| 401 | missing, invalid or stale signature (clock skew > 300 s) |
| 413 | body > 8 KB |
| 422 | schema violation: unknown `schema_version`, unknown or extra fields (a client-supplied `prediction` or `website_id` is rejected), bad method, path, ranges or timestamp |
| 429 | rate limit |
| 503 | model not loaded, database unavailable or website not registered |
| 500 | unexpected error (generic message, no stack trace) |

Validation errors list field names and messages, never the rejected values.

## Processing

1. The website is taken from the authenticated key (`SENTINEL_WEBSITE_SLUG`), never from the payload.
2. `sentinel_features.extract_features(path, query)` computes feature schema f1 (bodies are never
   received), and the model returns the anomaly score.
3. Label: `anomalous` if score ≥ `threshold`. Risk: `low` below `threshold`, `medium` up to
   `threshold_high`, `high` above. `confidence` is the probability of the predicted class.
4. `attack_tag` is the rule-based family (`sqli`, `xss`, `traversal`, `cmd_injection`, `other`),
   set only for anomalous predictions. It is a heuristic, not a model output.
5. `ingest_event()` stores the event, prediction and an alert (for medium/high risk) in one
   transaction. It is idempotent on `event_id`.

## Configuration

See `backend/.env.example`. At startup the API refuses to serve a model whose feature schema,
feature order, input width or class mapping differs from the code. `/health/ready` then
reports the model as not ready.
