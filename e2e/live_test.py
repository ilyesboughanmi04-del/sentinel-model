"""Live end-to-end test: MiniShop (Vercel) -> Sentinel API (Railway) -> Supabase.

Sends every case of live_cases.csv to the deployed MiniShop, then reads the
stored events back through the public, read-only Supabase key and scores the
whole pipeline: capture rate, classification, attack tags, alerts, latency.

Each request carries a marker parameter `e2e=<run>-<case>` (first in the query,
alphanumeric, so it adds no attack evidence) used to find its stored event.
The cases were written before the run and are not used for training or tuning.

Usage (from the repository root):
    SUPABASE_URL=... SUPABASE_PUBLISHABLE_KEY=... \
    python e2e/live_test.py [--minishop https://minishop-indol.vercel.app] [--delay 0.4]
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import secrets
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

HERE = Path(__file__).resolve().parent
CASES = HERE / "live_cases.csv"
REPORTS = HERE / "reports"

POST_BODIES = {
    "/api/contact": {"name": "E2E Tester", "email": "e2e@example.com", "message": "Automated end-to-end test message."},
    "/api/login": {"username": "e2e-user", "password": "not-the-password"},
}
CORE_FAMILIES = {"sqli", "xss", "traversal", "cmd_injection"}


def pct(values: list[float], q: float) -> float | None:
    if not values:
        return None
    s = sorted(values)
    k = (len(s) - 1) * q
    lo, hi = int(k), min(int(k) + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def parse_ts(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def send_cases(minishop: str, run: str, cases: list[dict], delay: float) -> list[dict]:
    sent = []
    with httpx.Client(timeout=20, headers={"User-Agent": "sentinel-e2e/1.0"}, follow_redirects=False) as client:
        for i, c in enumerate(cases):
            marker = f"e2e={run}-{i:02d}"
            query = marker + (f"&{c['query']}" if c["query"] else "")
            url = f"{minishop}{c['path']}?{query}"
            started = time.perf_counter()
            try:
                if c["method"] == "POST":
                    r = client.post(url, json=POST_BODIES.get(c["path"], {}))
                else:
                    r = client.get(url)
                status, error = r.status_code, None
            except httpx.HTTPError as exc:
                status, error = None, type(exc).__name__
            sent.append({**c, "case": i, "marker": f"{run}-{i:02d}", "http_status": status, "error": error,
                         "client_ms": round((time.perf_counter() - started) * 1000, 1)})
            time.sleep(delay)
    return sent


def fetch_events(sb_url: str, key: str, run: str) -> list[dict]:
    cols = ("event_id,observed_at,created_at,source,method,path,query_redacted,status_code,response_time_ms,"
            "predicted_label,anomaly_score,confidence,risk_level,attack_tag,processing_time_ms,alert_id,model_version")
    r = httpx.get(f"{sb_url}/rest/v1/v_events",
                  params={"select": cols, "query_redacted": f"like.e2e={run}-*", "limit": "1000"},
                  headers={"apikey": key, "Authorization": f"Bearer {key}"}, timeout=20)
    r.raise_for_status()
    return r.json()


def marker_of(query: str) -> str | None:
    first = query.split("&", 1)[0]
    return first[4:] if first.startswith("e2e=") else None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--minishop", default="https://minishop-indol.vercel.app")
    ap.add_argument("--delay", type=float, default=0.4, help="seconds between requests")
    ap.add_argument("--wait", type=float, default=90, help="max seconds to wait for events")
    args = ap.parse_args()

    sb_url = os.environ.get("SUPABASE_URL") or os.environ.get("NEXT_PUBLIC_SUPABASE_URL")
    key = os.environ.get("SUPABASE_PUBLISHABLE_KEY") or os.environ.get("NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY")
    if not sb_url or not key:
        print("Set SUPABASE_URL and SUPABASE_PUBLISHABLE_KEY (read-only key).", file=sys.stderr)
        return 2

    cases = list(csv.DictReader(CASES.open(encoding="utf-8")))
    run = secrets.token_hex(4)
    started_at = datetime.now(timezone.utc)
    print(f"run {run}: sending {len(cases)} requests to {args.minishop}")
    sent = send_cases(args.minishop.rstrip("/"), run, cases, args.delay)

    deadline = time.time() + args.wait
    events: dict[str, dict] = {}
    while time.time() < deadline:
        for e in fetch_events(sb_url, key, run):
            m = marker_of(e["query_redacted"])
            if m:
                events[m] = e
        if len(events) >= len(sent):
            break
        time.sleep(3)

    rows = []
    for s in sent:
        e = events.get(s["marker"])
        row = {**s, "stored": e is not None}
        if e:
            pipeline_ms = (parse_ts(e["created_at"]) - parse_ts(e["observed_at"])).total_seconds() * 1000
            row.update({k: e[k] for k in ("predicted_label", "anomaly_score", "risk_level", "attack_tag",
                                          "processing_time_ms", "alert_id", "status_code", "source", "model_version")})
            row["pipeline_ms"] = round(pipeline_ms, 1)
        rows.append(row)

    stored = [r for r in rows if r["stored"]]
    tp = sum(r["expected"] == "anomalous" and r["predicted_label"] == "anomalous" for r in stored)
    fp = sum(r["expected"] == "normal" and r["predicted_label"] == "anomalous" for r in stored)
    tn = sum(r["expected"] == "normal" and r["predicted_label"] == "normal" for r in stored)
    fn = sum(r["expected"] == "anomalous" and r["predicted_label"] == "normal" for r in stored)
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None

    by_family: dict[str, dict] = {}
    for r in stored:
        if r["expected"] != "anomalous":
            continue
        f = by_family.setdefault(r["family"], {"cases": 0, "detected": 0, "tag_correct": 0})
        f["cases"] += 1
        if r["predicted_label"] == "anomalous":
            f["detected"] += 1
            expected_tag = r["family"] if r["family"] in CORE_FAMILIES else "other"
            f["tag_correct"] += r["attack_tag"] == expected_tag

    alerts_ok = all((r["alert_id"] is not None) == (r["risk_level"] in ("medium", "high")) for r in stored)
    pipeline = [r["pipeline_ms"] for r in stored]
    inference = [r["processing_time_ms"] for r in stored if r["processing_time_ms"] is not None]
    client = [r["client_ms"] for r in rows if r["http_status"]]

    summary = {
        "run": run,
        "started_at": started_at.isoformat(),
        "minishop": args.minishop,
        "model_version": stored[0]["model_version"] if stored else None,
        "cases": len(rows),
        "minishop_errors": [r["case"] for r in rows if r["http_status"] is None or r["http_status"] >= 500],
        "stored": len(stored),
        "capture_rate": round(len(stored) / len(rows), 4),
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "precision": round(precision, 4) if precision is not None else None,
        "recall": round(recall, 4) if recall is not None else None,
        "false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else None,
        "by_family": by_family,
        "alerts_consistent_with_risk": alerts_ok,
        "latency_ms": {
            "request_to_stored_p50": pct(pipeline, 0.5), "request_to_stored_p95": pct(pipeline, 0.95),
            "request_to_stored_max": max(pipeline) if pipeline else None,
            "inference_p50": pct(inference, 0.5), "inference_p95": pct(inference, 0.95),
            "minishop_client_p50": pct(client, 0.5), "minishop_client_p95": pct(client, 0.95),
        },
        "false_positives": [{"case": r["case"], "path": r["path"], "query": r["query"], "note": r["note"],
                             "score": r["anomaly_score"]} for r in stored
                            if r["expected"] == "normal" and r["predicted_label"] == "anomalous"],
        "false_negatives": [{"case": r["case"], "family": r["family"], "path": r["path"], "query": r["query"],
                             "note": r["note"], "score": r["anomaly_score"]} for r in stored
                            if r["expected"] == "anomalous" and r["predicted_label"] == "normal"],
        "not_stored": [{"case": r["case"], "method": r["method"], "path": r["path"], "http_status": r["http_status"]}
                       for r in rows if not r["stored"]],
    }
    for k, v in summary["latency_ms"].items():
        summary["latency_ms"][k] = round(v, 1) if v is not None else None

    REPORTS.mkdir(exist_ok=True)
    out = REPORTS / f"live_{started_at:%Y%m%d}_{run}.json"
    out.write_text(json.dumps({"summary": summary, "rows": rows}, indent=2, default=str), encoding="utf-8")
    print(json.dumps(summary, indent=2, default=str))
    print(f"report: {out.relative_to(HERE.parent)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
