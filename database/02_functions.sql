-- Sentinel database functions and views (run 2/4).

-- ---------------------------------------------------------------------------
-- v_events: events joined with their prediction and alert, read by the dashboard.
-- security_invoker = true makes the view apply the caller's RLS policies.
-- ---------------------------------------------------------------------------
create view public.v_events
with (security_invoker = true) as
select
  e.id,
  e.event_id,
  w.slug              as website,
  e.observed_at,
  e.source,
  e.method,
  e.path,
  e.query_redacted,
  e.status_code,
  e.response_time_ms,
  e.request_body_size,
  e.content_type_category,
  e.path_length,
  e.query_length,
  e.url_length,
  e.query_parameter_count,
  e.features,
  e.feature_schema_version,
  e.attack_tag,
  p.id                as prediction_id,
  p.predicted_label,
  p.anomaly_score,
  p.confidence,
  p.threshold,
  p.risk_level,
  p.model_version,
  p.processing_time_ms,
  a.id                as alert_id,
  a.severity          as alert_severity,
  a.status            as alert_status,
  e.created_at
from public.request_events e
join public.websites w        on w.id = e.website_id
left join public.predictions p on p.event_id = e.id
left join public.security_alerts a on a.prediction_id = p.id;

-- ---------------------------------------------------------------------------
-- v_alerts: alerts with the event context needed by the Threat Detection page.
-- ---------------------------------------------------------------------------
create view public.v_alerts
with (security_invoker = true) as
select
  a.id,
  a.severity,
  a.title,
  a.description,
  a.status,
  a.created_at,
  a.resolved_at,
  p.id              as prediction_id,
  p.predicted_label,
  p.confidence,
  p.anomaly_score,
  p.risk_level,
  p.model_version,
  e.id              as request_event_id,
  e.event_id,
  w.slug            as website,
  e.observed_at,
  e.method,
  e.path,
  e.query_redacted,
  e.status_code,
  e.attack_tag,
  e.features
from public.security_alerts a
join public.predictions p     on p.id = a.prediction_id
join public.request_events e  on e.id = p.event_id
join public.websites w        on w.id = e.website_id;

-- ---------------------------------------------------------------------------
-- ingest_event: atomically stores one event, its prediction and an optional
-- alert. Idempotent on event_id: a duplicate returns the stored prediction.
-- Called only by the Sentinel API with the service-role key.
--
--   p_website_slug  website resolved by the API from the authenticated key
--   p_event         request_events columns (observed_at, method, path, ...)
--   p_prediction    predictions columns (model_version, predicted_label, ...)
--   p_alert         {severity, title, description} or null
-- ---------------------------------------------------------------------------
create function public.ingest_event(
  p_website_slug text,
  p_event        jsonb,
  p_prediction   jsonb,
  p_alert        jsonb default null
)
returns jsonb
language plpgsql
security invoker
set search_path = ''
as $$
declare
  v_website_id    uuid;
  v_event_row_id  uuid;
  v_prediction_id uuid;
  v_alert_id      uuid;
  v_existing      jsonb;
begin
  select id into v_website_id
  from public.websites
  where slug = p_website_slug and is_active;

  if v_website_id is null then
    raise exception 'unknown or inactive website' using errcode = 'P0002';
  end if;

  insert into public.request_events (
    event_id, website_id, schema_version, source, observed_at, method, path,
    query_redacted, path_length, query_length, url_length, query_parameter_count,
    request_body_size, content_type_category, status_code, response_time_ms,
    features, feature_schema_version, attack_tag
  ) values (
    p_event ->> 'event_id',
    v_website_id,
    p_event ->> 'schema_version',
    p_event ->> 'source',
    (p_event ->> 'observed_at')::timestamptz,
    p_event ->> 'method',
    p_event ->> 'path',
    coalesce(p_event ->> 'query_redacted', ''),
    (p_event ->> 'path_length')::integer,
    (p_event ->> 'query_length')::integer,
    (p_event ->> 'url_length')::integer,
    (p_event ->> 'query_parameter_count')::integer,
    coalesce((p_event ->> 'request_body_size')::bigint, 0),
    p_event ->> 'content_type_category',
    (p_event ->> 'status_code')::integer,
    (p_event ->> 'response_time_ms')::double precision,
    coalesce(p_event -> 'features', '{}'::jsonb),
    p_event ->> 'feature_schema_version',
    p_event ->> 'attack_tag'
  )
  on conflict (event_id) do nothing
  returning id into v_event_row_id;

  -- Duplicate delivery: return what was stored the first time.
  if v_event_row_id is null then
    select jsonb_build_object(
      'status', 'duplicate',
      'request_event_id', e.id,
      'prediction', jsonb_build_object(
        'label', p.predicted_label,
        'confidence', p.confidence,
        'risk_level', p.risk_level,
        'attack_tag', e.attack_tag,
        'model_version', p.model_version
      )
    )
    into v_existing
    from public.request_events e
    left join public.predictions p on p.event_id = e.id
    where e.event_id = p_event ->> 'event_id';
    return v_existing;
  end if;

  insert into public.predictions (
    event_id, model_version, predicted_label, anomaly_score, confidence,
    threshold, risk_level, processing_time_ms
  ) values (
    v_event_row_id,
    p_prediction ->> 'model_version',
    p_prediction ->> 'predicted_label',
    (p_prediction ->> 'anomaly_score')::double precision,
    (p_prediction ->> 'confidence')::double precision,
    (p_prediction ->> 'threshold')::double precision,
    p_prediction ->> 'risk_level',
    (p_prediction ->> 'processing_time_ms')::double precision
  )
  returning id into v_prediction_id;

  if p_alert is not null and jsonb_typeof(p_alert) = 'object' then
    insert into public.security_alerts (prediction_id, severity, title, description)
    values (
      v_prediction_id,
      p_alert ->> 'severity',
      p_alert ->> 'title',
      coalesce(p_alert ->> 'description', '')
    )
    returning id into v_alert_id;
  end if;

  return jsonb_build_object(
    'status', 'processed',
    'request_event_id', v_event_row_id,
    'prediction_id', v_prediction_id,
    'alert_id', v_alert_id
  );
end;
$$;

-- ---------------------------------------------------------------------------
-- dashboard_analytics: every aggregate the Overview and Analytics pages need,
-- for one period, in one round trip. Definitions follow spec §9.5:
--   total = unique ingested events in period; anomaly_rate = anomalous / classified * 100;
--   open_alerts = alerts currently open or reviewing (not period-bound).
-- ---------------------------------------------------------------------------
create function public.dashboard_analytics(
  p_from   timestamptz,
  p_to     timestamptz,
  p_bucket interval default interval '1 hour'
)
returns jsonb
language plpgsql
stable
security invoker
set search_path = ''
as $$
declare
  v_result jsonb;
begin
  if p_from is null or p_to is null or p_to <= p_from then
    raise exception 'invalid period' using errcode = '22023';
  end if;
  if p_to - p_from > interval '90 days' then
    raise exception 'period too long (max 90 days)' using errcode = '22023';
  end if;
  -- date_bin needs a fixed-length stride (no months or years).
  if extract(month from p_bucket) <> 0 or extract(year from p_bucket) <> 0 then
    raise exception 'bucket must be expressed in days, hours or minutes' using errcode = '22023';
  end if;
  if p_bucket < interval '1 minute' or (extract(epoch from p_to - p_from) / extract(epoch from p_bucket)) > 2000 then
    raise exception 'bucket too small for period (max 2000 buckets)' using errcode = '22023';
  end if;

  with ev as (
    select e.observed_at, e.method, e.path, e.status_code, e.attack_tag,
           p.predicted_label, p.risk_level
    from public.request_events e
    left join public.predictions p on p.event_id = e.id
    where e.observed_at >= p_from and e.observed_at < p_to
  ),
  totals as (
    select
      count(*)                                               as total,
      count(*) filter (where predicted_label = 'normal')     as normal,
      count(*) filter (where predicted_label = 'anomalous')  as anomalous,
      count(*) filter (where predicted_label is not null)    as classified
    from ev
  ),
  buckets as (
    select b as bucket
    from generate_series(p_from, p_to - interval '1 microsecond', p_bucket) b
  ),
  timeline as (
    select b.bucket,
           count(ev.observed_at)                                               as total,
           count(ev.observed_at) filter (where ev.predicted_label = 'anomalous') as anomalous
    from buckets b
    left join ev on pg_catalog.date_bin(p_bucket, ev.observed_at, p_from) = b.bucket
    group by b.bucket
  )
  select jsonb_build_object(
    'period', jsonb_build_object('from', p_from, 'to', p_to, 'bucket', p_bucket::text),
    'summary', (
      select jsonb_build_object(
        'total', t.total,
        'normal', t.normal,
        'anomalous', t.anomalous,
        'anomaly_rate', case when t.classified = 0 then 0
                             else round(t.anomalous * 100.0 / t.classified, 2) end,
        'open_alerts', (select count(*) from public.security_alerts
                        where status in ('open', 'reviewing'))
      ) from totals t
    ),
    'timeline', coalesce((
      select jsonb_agg(jsonb_build_object(
               'bucket', bucket, 'total', total, 'anomalous', anomalous,
               'anomaly_rate', case when total = 0 then 0 else round(anomalous * 100.0 / total, 2) end)
             order by bucket)
      from timeline), '[]'::jsonb),
    'methods', coalesce((
      select jsonb_agg(jsonb_build_object('key', method, 'count', c) order by c desc)
      from (select method, count(*) c from ev group by method) x), '[]'::jsonb),
    'statuses', coalesce((
      select jsonb_agg(jsonb_build_object('key', k, 'count', c) order by c desc)
      from (select coalesce(status_code::text, 'n/a') k, count(*) c from ev group by 1) x), '[]'::jsonb),
    'labels', coalesce((
      select jsonb_agg(jsonb_build_object('key', k, 'count', c) order by c desc)
      from (select coalesce(predicted_label, 'unclassified') k, count(*) c from ev group by 1) x), '[]'::jsonb),
    'risk_levels', coalesce((
      select jsonb_agg(jsonb_build_object('key', risk_level, 'count', c) order by c desc)
      from (select risk_level, count(*) c from ev where risk_level is not null group by 1) x), '[]'::jsonb),
    'attack_tags', coalesce((
      select jsonb_agg(jsonb_build_object('key', attack_tag, 'count', c) order by c desc)
      from (select attack_tag, count(*) c from ev where attack_tag is not null group by 1) x), '[]'::jsonb),
    'top_paths', coalesce((
      select jsonb_agg(jsonb_build_object('path', path, 'count', c, 'anomalous', a) order by c desc)
      from (select path, count(*) c, count(*) filter (where predicted_label = 'anomalous') a
            from ev group by path order by count(*) desc limit 10) x), '[]'::jsonb),
    'top_suspicious_paths', coalesce((
      select jsonb_agg(jsonb_build_object('path', path, 'anomalous', a) order by a desc)
      from (select path, count(*) a from ev where predicted_label = 'anomalous'
            group by path order by count(*) desc limit 10) x), '[]'::jsonb)
  )
  into v_result;

  return v_result;
end;
$$;

-- ---------------------------------------------------------------------------
-- purge_old_telemetry: retention (PLAN.md §1 #10). Deletes events older than
-- p_days, except those whose alert is still open/reviewing or was resolved
-- within the last p_days. Predictions and alerts cascade.
-- ---------------------------------------------------------------------------
create function public.purge_old_telemetry(p_days integer default 30)
returns integer
language plpgsql
security invoker
set search_path = ''
as $$
declare
  v_deleted integer;
begin
  if p_days < 1 then
    raise exception 'p_days must be >= 1' using errcode = '22023';
  end if;

  delete from public.request_events e
  where e.observed_at < now() - make_interval(days => p_days)
    and not exists (
      select 1
      from public.predictions p
      join public.security_alerts a on a.prediction_id = p.id
      where p.event_id = e.id
        and (a.status in ('open', 'reviewing')
             or a.resolved_at > now() - make_interval(days => p_days))
    );
  get diagnostics v_deleted = row_count;
  return v_deleted;
end;
$$;
