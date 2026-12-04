"""Backend tests (spec §12.2)."""

import json
import time
from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app

from .conftest import SECRET, make_event, signed_headers


# --- ingestion: happy path ---------------------------------------------------
def test_valid_normal_event_is_processed(post_event, store):
    event = make_event()
    r = post_event(event)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["status"] == "processed"
    assert body["prediction"]["label"] == "normal"
    assert body["prediction"]["risk_level"] == "low"
    assert body["prediction"]["attack_tag"] is None
    stored = store.events[event["event_id"]]
    assert stored["slug"] == "minishop"
    assert stored["alert"] is None
    assert stored["event"]["feature_schema_version"] == "f1"
    assert stored["event"]["query_parameter_count"] == 1
    assert set(stored["prediction"]) >= {"model_version", "predicted_label", "anomaly_score", "threshold"}


def test_attack_event_creates_alert(post_event, store):
    event = make_event(query="q=%27+UNION+SELECT+username%2C+password+FROM+users--")
    r = post_event(event)
    assert r.status_code == 201
    pred = r.json()["prediction"]
    assert pred["label"] == "anomalous"
    assert pred["risk_level"] in {"medium", "high"}
    assert pred["attack_tag"] == "sqli"
    alert = store.events[event["event_id"]]["alert"]
    assert alert["severity"] == pred["risk_level"]
    assert alert["title"].startswith("Suspected SQL injection")
    assert "not proof" in alert["description"]


def test_model_returns_valid_class_and_confidence(post_event):
    for q in ["q=phone", "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", ""]:
        p = post_event(make_event(query=q)).json()["prediction"]
        assert p["label"] in {"normal", "anomalous"}
        assert 0.5 <= p["confidence"] <= 1.0


def test_duplicate_event_is_idempotent(post_event, store):
    event = make_event(query="q=%3Cscript%3E")
    first, second = post_event(event), post_event(event)
    assert first.status_code == 201 and second.status_code == 200
    assert second.json()["status"] == "duplicate"
    assert second.json()["prediction"]["label"] == first.json()["prediction"]["label"]
    assert len(store.events) == 1


# --- ingestion: authentication -----------------------------------------------
def test_missing_signature_rejected(client):
    r = client.post("/api/v1/events", content=json.dumps(make_event()), headers={"Content-Type": "application/json"})
    assert r.status_code == 401
    assert r.json() == {"error": "invalid or missing signature"}


def test_wrong_secret_rejected(post_event):
    body = json.dumps(make_event()).encode()
    assert post_event(raw=body, headers=signed_headers(body, secret="x" * 64)).status_code == 401


def test_tampered_body_rejected(post_event):
    body = json.dumps(make_event()).encode()
    headers = signed_headers(body)
    tampered = body.replace(b"laptop", b"laptoq")
    assert post_event(raw=tampered, headers=headers).status_code == 401


def test_stale_timestamp_rejected(post_event):
    body = json.dumps(make_event()).encode()
    assert post_event(raw=body, headers=signed_headers(body, ts=int(time.time()) - 3600)).status_code == 401


def test_unconfigured_secret_rejects_everything(store):
    with TestClient(create_app(Settings(ingest_secret=""), store)) as c:
        body = json.dumps(make_event()).encode()
        assert c.post("/api/v1/events", content=body, headers=signed_headers(body, secret="")).status_code == 401


# --- ingestion: validation ------------------------------------------------------
def test_unsupported_schema_version_rejected(post_event):
    r = post_event(make_event(schema_version="2.0"))
    assert r.status_code == 422
    assert any(d["field"] == "schema_version" for d in r.json()["details"])


def test_client_supplied_prediction_rejected(post_event):
    r = post_event(make_event(prediction={"label": "normal"}))
    assert r.status_code == 422


def test_client_supplied_website_rejected(post_event):
    assert post_event(make_event(website_id="someone-else")).status_code == 422


def test_invalid_fields_rejected(post_event):
    for bad in [{"method": "HACK"}, {"path": "no-slash"}, {"status_code": 999}, {"request_body_size": -1},
                {"timestamp": "yesterday"}, {"timestamp": "2026-12-04T10:00:00"}, {"event_id": "bad id!"},
                {"content_type_category": "xml"}, {"timestamp": "2020-01-01T00:00:00Z"}]:
        r = post_event(make_event(**bad))
        assert r.status_code == 422, bad
        assert "details" in r.json()


def test_validation_errors_do_not_echo_input(post_event):
    r = post_event(make_event(method="<script>evil</script>"))
    assert r.status_code == 422
    assert "evil" not in r.text


def test_malformed_json_rejected(post_event):
    assert post_event(raw=b"{not json").status_code == 400


def test_oversized_payload_rejected(post_event):
    r = post_event(make_event(query="q=" + "a" * 9000))
    assert r.status_code == 413


def test_rate_limit(store):
    settings = Settings(ingest_secret=SECRET, ingest_rate_per_minute=3)
    with TestClient(create_app(settings, store)) as c:
        codes = []
        for _ in range(5):
            body = json.dumps(make_event()).encode()
            codes.append(c.post("/api/v1/events", content=body, headers=signed_headers(body)).status_code)
        assert codes[:3] == [201, 201, 201] and codes[3:] == [429, 429]


# --- dependencies failing --------------------------------------------------------
def test_database_failure_returns_503(post_event, store):
    store.fail = True
    r = post_event()
    assert r.status_code == 503
    assert r.json() == {"error": "database unavailable"}


def test_model_failure_reflected_in_readiness(store, tmp_path: Path):
    settings = Settings(ingest_secret=SECRET, model_dir=tmp_path)
    with TestClient(create_app(settings, store)) as c:
        r = c.get("/health/ready")
        assert r.status_code == 503
        assert r.json()["checks"]["model"]["ok"] is False
        body = json.dumps(make_event()).encode()
        assert c.post("/api/v1/events", content=body, headers=signed_headers(body)).status_code == 503
        assert c.get("/api/v1/model/info").status_code == 503
        assert c.get("/health").status_code == 200


def test_mismatched_artifact_schema_refused(store, tmp_path: Path):
    import shutil

    src = Path(__file__).resolve().parents[1] / "artifacts"
    shutil.copy(src / "model.joblib", tmp_path / "model.joblib")
    meta = json.loads((src / "model_meta.json").read_text())
    meta["feature_names"] = list(reversed(meta["feature_names"]))
    (tmp_path / "model_meta.json").write_text(json.dumps(meta))
    with TestClient(create_app(Settings(ingest_secret=SECRET, model_dir=tmp_path), store)) as c:
        assert "order" in c.get("/health/ready").json()["checks"]["model"]["detail"]


# --- health and model info ---------------------------------------------------------
def test_health_and_readiness(client, store):
    assert client.get("/health").json()["status"] == "ok"
    r = client.get("/health/ready")
    assert r.status_code == 200 and r.json()["status"] == "ready"
    store.fail = True
    r = client.get("/health/ready")
    assert r.status_code == 503 and r.json()["checks"]["database"]["ok"] is False


def test_model_info(client):
    info = client.get("/api/v1/model/info").json()
    assert info["model_version"].startswith("sentinel-")
    assert info["classes"] == ["normal", "anomalous"]
    assert len(info["feature_names"]) == 20
    assert "training" not in info


# --- dashboard endpoints -------------------------------------------------------------
def test_events_pagination_and_filters(client, store):
    r = client.get("/api/v1/events", params={"limit": 10, "offset": 20, "method": "GET", "label": "anomalous",
                                             "risk": "high", "status_code": 404, "path": "/api/search",
                                             "from": "2026-12-01T00:00:00Z"})
    assert r.status_code == 200
    assert r.json() == {"items": [], "total": 0, "limit": 10, "offset": 20}
    _, relation, params = store.calls[-1]
    assert relation == "v_events"
    p = dict(params)
    assert p["limit"] == "10" and p["offset"] == "20" and p["order"] == "observed_at.desc"
    assert p["predicted_label"] == "eq.anomalous" and p["risk_level"] == "eq.high"
    assert p["path"] == "ilike.*/api/search*" and p["observed_at"].startswith("gte.2026-12-01")


def test_events_filter_validation(client):
    assert client.get("/api/v1/events", params={"limit": 1000}).status_code == 422
    assert client.get("/api/v1/events", params={"label": "evil"}).status_code == 422
    assert client.get("/api/v1/events", params={"path": "a,b)or(1"}).status_code == 422
    assert client.get("/api/v1/events/bad id!").status_code in (404, 422)


def test_event_not_found(client):
    assert client.get("/api/v1/events/0123456789abcdef").status_code == 404


def test_alerts_and_analytics(client, store):
    assert client.get("/api/v1/alerts", params={"status": "open"}).status_code == 200
    assert store.calls[-1][1] == "v_alerts"
    assert client.get("/api/v1/analytics/summary").status_code == 200
    r = client.get("/api/v1/analytics/timeline", params={"bucket": "15m"})
    assert r.status_code == 200 and store.calls[-1][2]["p_bucket"] == "15 minutes"
    bad = client.get("/api/v1/analytics/summary", params={"from": "2026-01-01T00:00:00Z", "to": "2026-12-01T00:00:00Z"})
    assert bad.status_code == 422


def test_cors_only_for_dashboard_origin(client):
    ok = client.get("/health", headers={"Origin": "https://dashboard.example"})
    assert ok.headers.get("access-control-allow-origin") == "https://dashboard.example"
    other = client.get("/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in other.headers


def test_security_headers_and_no_stack_traces(client):
    r = client.get("/does-not-exist")
    assert r.status_code == 404
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "Traceback" not in r.text
