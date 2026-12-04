# Sentinel database (Supabase)

Run in the Supabase **SQL Editor**, in order, on the Sentinel project:

1. `01_schema.sql`: tables, constraints, indexes
2. `02_functions.sql`: views `v_events` / `v_alerts`, `ingest_event`, `dashboard_analytics`, `purge_old_telemetry`
3. `03_policies.sql`: RLS, privileges, Realtime publication
4. `04_seed.sql`: the `minishop` website row

Then verify public access from your machine:

```bash
node database/verify_public_access.mjs <SUPABASE_URL> <PUBLISHABLE_KEY>
```

## Access model

| Role | Can |
|---|---|
| `anon` / `authenticated` (dashboard, public) | `SELECT` tables and views, call `dashboard_analytics` |
| `service_role` (Sentinel API on Railway only) | everything; the only caller of `ingest_event` and `purge_old_telemetry` |

There are no write policies for public roles, and their table write privileges are revoked.
The service-role key must never reach a browser.

## Notes
- `request_events.observed_at` is the spec's `timestamp` column, renamed because `timestamp` is a reserved word.
- `ingest_event` writes the event, prediction and optional alert in one transaction and is
  idempotent on `event_id`. The dashboard's Realtime subscription is on `predictions`, which
  is inserted after its event, so the joined `v_events` row is complete when the notification arrives.
- `dashboard_analytics(from, to, bucket)` covers at most 90 days and 2000 buckets, and buckets are aligned to `from`.
- Retention: `select public.purge_old_telemetry(30);` keeps events whose alert is still
  open/reviewing or was resolved within the window. It can be scheduled with pg_cron (see `04_seed.sql`).
