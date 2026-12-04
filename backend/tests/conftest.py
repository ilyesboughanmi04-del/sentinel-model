import json
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(BACKEND), str(BACKEND.parent)]

from fastapi.testclient import TestClient  # noqa: E402

from app.core.config import Settings  # noqa: E402
from app.core.security import sign  # noqa: E402
from app.main import create_app  # noqa: E402
from app.services.store import StoreError  # noqa: E402

SECRET = "s" * 64


class FakeStore:
    """In-memory stand-in for SupabaseStore implementing ingest_event semantics."""

    def __init__(self):
        self.events: dict[str, dict] = {}
        self.fail = False
        self.calls: list[tuple] = []

    async def ping(self):
        return not self.fail

    async def ingest(self, slug, event, prediction, alert):
        if self.fail:
            raise StoreError("down")
        stored = self.events.get(event["event_id"])
        if stored:
            return {"status": "duplicate", "prediction": {
                "label": stored["prediction"]["predicted_label"], "confidence": stored["prediction"]["confidence"],
                "risk_level": stored["prediction"]["risk_level"], "attack_tag": stored["event"]["attack_tag"],
                "model_version": stored["prediction"]["model_version"]}}
        self.events[event["event_id"]] = {"slug": slug, "event": event, "prediction": prediction, "alert": alert}
        return {"status": "processed"}

    async def select(self, relation, params, count=False):
        if self.fail:
            raise StoreError("down")
        self.calls.append(("select", relation, params))
        return [], 0

    async def rpc(self, name, args):
        if self.fail:
            raise StoreError("down")
        self.calls.append(("rpc", name, args))
        return {"period": {}, "summary": {"total": 0}, "timeline": []}


def make_event(**overrides) -> dict:
    event = {
        "schema_version": "1.0",
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": "route",
        "method": "GET",
        "path": "/api/search",
        "query": "q=laptop",
        "request_body_size": 0,
        "content_type_category": "none",
        "status_code": 200,
        "response_time_ms": 4.2,
    }
    event.update(overrides)
    return event


def signed_headers(body: bytes, secret: str = SECRET, ts: int | None = None) -> dict:
    timestamp = str(int(time.time()) if ts is None else ts)
    return {
        "Content-Type": "application/json",
        "X-Sentinel-Timestamp": timestamp,
        "X-Sentinel-Signature": sign(secret, timestamp, body),
    }


@pytest.fixture
def store():
    return FakeStore()


@pytest.fixture
def settings():
    return Settings(ingest_secret=SECRET, allowed_origins=["https://dashboard.example"])


@pytest.fixture
def client(settings, store):
    with TestClient(create_app(settings, store)) as c:
        yield c


@pytest.fixture
def post_event(client):
    def _post(event: dict | None = None, raw: bytes | None = None, headers: dict | None = None):
        body = raw if raw is not None else json.dumps(event or make_event()).encode()
        return client.post("/api/v1/events", content=body, headers=headers or signed_headers(body))
    return _post
