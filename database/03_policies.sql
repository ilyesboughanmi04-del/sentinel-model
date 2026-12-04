-- Sentinel access control (run 3/4).
--
-- Model: the dashboard is PUBLIC and READ-ONLY (PLAN.md §1 #6).
--   anon / authenticated : SELECT on tables and views, EXECUTE on dashboard_analytics only.
--   service_role         : used only by the Sentinel API on Railway (bypasses RLS),
--                          the only role allowed to call ingest_event / purge_old_telemetry.
-- No INSERT / UPDATE / DELETE policy exists for anon or authenticated, and their
-- table privileges are revoked as a second layer.

-- ---------------------------------------------------------------------------
-- Row Level Security
-- ---------------------------------------------------------------------------
alter table public.websites        enable row level security;
alter table public.request_events  enable row level security;
alter table public.predictions     enable row level security;
alter table public.security_alerts enable row level security;
alter table public.model_registry  enable row level security;

create policy "public read websites"        on public.websites        for select to anon, authenticated using (true);
create policy "public read request_events"  on public.request_events  for select to anon, authenticated using (true);
create policy "public read predictions"     on public.predictions     for select to anon, authenticated using (true);
create policy "public read security_alerts" on public.security_alerts for select to anon, authenticated using (true);
create policy "public read model_registry"  on public.model_registry  for select to anon, authenticated using (true);

-- ---------------------------------------------------------------------------
-- Table privileges (defence in depth: Supabase grants ALL to anon by default).
-- ---------------------------------------------------------------------------
revoke all on public.websites, public.request_events, public.predictions,
              public.security_alerts, public.model_registry
  from anon, authenticated;
grant select on public.websites, public.request_events, public.predictions,
                public.security_alerts, public.model_registry
  to anon, authenticated;

revoke all on public.v_events, public.v_alerts from anon, authenticated;
grant select on public.v_events, public.v_alerts to anon, authenticated;

-- ---------------------------------------------------------------------------
-- Function privileges. Functions are executable by PUBLIC by default.
-- ---------------------------------------------------------------------------
revoke all on function public.ingest_event(text, jsonb, jsonb, jsonb) from public, anon, authenticated;
grant execute on function public.ingest_event(text, jsonb, jsonb, jsonb) to service_role;

revoke all on function public.purge_old_telemetry(integer) from public, anon, authenticated;
grant execute on function public.purge_old_telemetry(integer) to service_role;

revoke all on function public.dashboard_analytics(timestamptz, timestamptz, interval) from public;
grant execute on function public.dashboard_analytics(timestamptz, timestamptz, interval)
  to anon, authenticated, service_role;

-- ---------------------------------------------------------------------------
-- Realtime: the dashboard listens for new predictions (inserted after the
-- event in the same transaction) and alerts. Realtime enforces the SELECT
-- policies above.
-- ---------------------------------------------------------------------------
alter publication supabase_realtime add table public.predictions, public.security_alerts;
