"""HMAC request signing between MiniShop and Sentinel.

MiniShop sends:
    X-Sentinel-Timestamp: unix seconds
    X-Sentinel-Signature: hex HMAC-SHA256(secret, f"{timestamp}.{raw_body}")

The timestamp bounds replay to the allowed clock skew; event_id uniqueness in
the database makes a replay inside that window a harmless duplicate.
"""

from __future__ import annotations

import hashlib
import hmac
import time


class SignatureError(Exception):
    """Authentication failed. The message is for logs only, never for clients."""


def sign(secret: str, timestamp: str, body: bytes) -> str:
    return hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()


def verify_signature(
    secret: str,
    timestamp: str | None,
    signature: str | None,
    body: bytes,
    max_skew_s: int,
    now: float | None = None,
) -> None:
    if not secret:
        raise SignatureError("ingestion secret not configured")
    if not timestamp or not signature:
        raise SignatureError("missing signature headers")
    if not timestamp.isdigit() or len(timestamp) > 12:
        raise SignatureError("malformed timestamp")
    current = time.time() if now is None else now
    if abs(current - int(timestamp)) > max_skew_s:
        raise SignatureError("timestamp outside allowed skew")
    expected = sign(secret, timestamp, body)
    if not hmac.compare_digest(expected, signature.strip().lower()):
        raise SignatureError("signature mismatch")
