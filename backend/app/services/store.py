"""Supabase access through PostgREST with the service-role key (server-side only)."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

import httpx

log = logging.getLogger("sentinel.store")


class StoreError(Exception):
    """Database unavailable or rejected the request. Details go to logs only."""


class UnknownWebsiteError(StoreError):
    pass


class SupabaseStore:
    def __init__(self, url: str, service_role_key: str, timeout_s: float = 5.0) -> None:
        self._client = httpx.AsyncClient(
            base_url=f"{url}/rest/v1",
            headers={
                "apikey": service_role_key,
                "Authorization": f"Bearer {service_role_key}",
                "Content-Type": "application/json",
            },
            timeout=timeout_s,
        )

    async def close(self) -> None:
        await self._client.aclose()

    async def _request(self, method: str, path: str, **kwargs) -> httpx.Response:
        try:
            response = await self._client.request(method, path, **kwargs)
        except httpx.HTTPError as exc:
            log.warning("database request failed: %s %s (%s)", method, path.split("?")[0], type(exc).__name__)
            raise StoreError("database unreachable") from exc
        if response.status_code >= 400:
            body = response.text[:300]
            log.warning("database error %s on %s %s: %s", response.status_code, method, path.split("?")[0], body)
            if "unknown or inactive website" in body:
                raise UnknownWebsiteError("website not registered")
            raise StoreError(f"database returned {response.status_code}")
        return response

    # -- health ------------------------------------------------------------
    async def ping(self) -> bool:
        try:
            await self._request("GET", "/websites", params={"select": "id", "limit": "1"})
            return True
        except StoreError:
            return False

    # -- ingestion ---------------------------------------------------------
    async def ingest(self, website_slug: str, event: dict, prediction: dict, alert: dict | None) -> dict:
        response = await self._request(
            "POST",
            "/rpc/ingest_event",
            json={"p_website_slug": website_slug, "p_event": event, "p_prediction": prediction, "p_alert": alert},
        )
        return response.json()

    async def register_model(self, meta: dict) -> None:
        """Records the deployed model and marks it as the only active one."""
        await self._request("PATCH", "/model_registry", params={"version": f"neq.{meta['model_version']}"},
                            json={"is_active": False})
        row = {
            "version": meta["model_version"],
            "model_type": meta.get("model_type", ""),
            "dataset": meta.get("dataset", ""),
            "feature_schema_version": meta["feature_schema_version"],
            "feature_names": meta["feature_names"],
            "classes": meta["classes"],
            "threshold": meta["threshold"],
            "threshold_high": meta["threshold_high"],
            "metrics": meta.get("metrics", {}),
            "trained_at": meta.get("trained_at"),
            "deployed_at": datetime.now(timezone.utc).isoformat(),
            "is_active": True,
        }
        await self._request(
            "POST", "/model_registry", params={"on_conflict": "version"}, json=row,
            headers={"Prefer": "resolution=merge-duplicates,return=minimal"},
        )

    # -- dashboard reads ---------------------------------------------------
    async def select(self, relation: str, params: dict[str, str], count: bool = False) -> tuple[list[dict], int | None]:
        headers = {"Prefer": "count=exact"} if count else {}
        response = await self._request("GET", f"/{relation}", params=params, headers=headers)
        total = None
        if count and "content-range" in response.headers:
            tail = response.headers["content-range"].split("/")[-1]
            total = int(tail) if tail.isdigit() else None
        return response.json(), total

    async def rpc(self, name: str, args: dict[str, Any]) -> Any:
        return (await self._request("POST", f"/rpc/{name}", json=args)).json()
