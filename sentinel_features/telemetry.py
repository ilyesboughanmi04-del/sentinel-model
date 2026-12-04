"""Descriptive request metrics stored with each event (spec §8.3).

These are telemetry columns for the dashboard, not model features.
"""

from __future__ import annotations


def telemetry_metrics(path: str, query: str) -> dict[str, int]:
    path = path or "/"
    query = query or ""
    return {
        "path_length": len(path),
        "query_length": len(query),
        "url_length": len(path) + (len(query) + 1 if query else 0),
        "query_parameter_count": sum(1 for part in query.split("&") if part) if query else 0,
    }
