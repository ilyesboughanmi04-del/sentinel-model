-- Sentinel database schema (run 1/4).
-- Tables, constraints and indexes. Safe to run on an empty Supabase project.
-- All timestamps are timestamptz (stored in UTC).

-- ---------------------------------------------------------------------------
-- websites: monitored websites. Identity is resolved server-side from the
-- ingestion key, never trusted from the event payload.
-- ---------------------------------------------------------------------------
create table public.websites (
  id          uuid primary key default gen_random_uuid(),
  name        text not null check (char_length(name) between 1 and 100),
  slug        text not null unique check (slug ~ '^[a-z0-9-]{2,50}$'),
  domain      text not null check (char_length(domain) between 1 and 253),
  is_active   boolean not null default true,
  created_at  timestamptz not null default now()
);

-- ---------------------------------------------------------------------------
-- request_events: safe telemetry for one observed request.
-- `observed_at` is the spec's `timestamp` column (renamed: reserved word).
-- `features` holds the full feature vector used by the model (schema in
-- feature_schema_version); a few size features are also columns for filtering.
-- ---------------------------------------------------------------------------
create table public.request_events (
  id                     uuid primary key default gen_random_uuid(),
  event_id               text not null unique check (char_length(event_id) between 1 and 64),
  website_id             uuid not null references public.websites (id) on delete cascade,
  schema_version         text not null check (char_length(schema_version) <= 16),
  source                 text not null check (source in ('proxy', 'route')),
  observed_at            timestamptz not null,
  method                 text not null
                           check (method in ('GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS')),
  path                   text not null check (char_length(path) between 1 and 1024),
  query_redacted         text not null default '' check (char_length(query_redacted) <= 512),
  path_length            integer not null check (path_length >= 0),
  query_length           integer not null check (query_length >= 0),
  url_length             integer not null check (url_length >= 0),
  query_parameter_count  integer not null check (query_parameter_count >= 0),
  request_body_size      bigint not null default 0 check (request_body_size >= 0),
  content_type_category  text not null
                           check (content_type_category in ('none', 'json', 'form', 'multipart', 'text', 'other')),
  status_code            integer check (status_code between 100 and 599),
  response_time_ms       double precision check (response_time_ms >= 0),
  features               jsonb not null default '{}'::jsonb,
  feature_schema_version text not null check (char_length(feature_schema_version) <= 16),
  attack_tag             text check (attack_tag in ('sqli', 'xss', 'traversal', 'cmd_injection', 'other')),
  created_at             timestamptz not null default now()
);

comment on column public.request_events.attack_tag is
  'Rule-based heuristic family tag. NOT a model output.';
comment on column public.request_events.query_redacted is
  'Query string after agent-side redaction, truncated for display.';

-- ---------------------------------------------------------------------------
-- predictions: one final model prediction per event (v1).
-- ---------------------------------------------------------------------------
create table public.predictions (
  id                  uuid primary key default gen_random_uuid(),
  event_id            uuid not null unique references public.request_events (id) on delete cascade,
  model_version       text not null check (char_length(model_version) <= 64),
  predicted_label     text not null check (predicted_label in ('normal', 'anomalous')),
  anomaly_score       double precision not null check (anomaly_score between 0 and 1),
  confidence          double precision not null check (confidence between 0 and 1),
  threshold           double precision not null check (threshold between 0 and 1),
  risk_level          text not null check (risk_level in ('low', 'medium', 'high')),
  processing_time_ms  double precision check (processing_time_ms >= 0),
  created_at          timestamptz not null default now()
);

-- ---------------------------------------------------------------------------
-- security_alerts: created for anomalous predictions (medium/high risk).
-- ---------------------------------------------------------------------------
create table public.security_alerts (
  id             uuid primary key default gen_random_uuid(),
  prediction_id  uuid not null unique references public.predictions (id) on delete cascade,
  severity       text not null check (severity in ('medium', 'high')),
  title          text not null check (char_length(title) between 1 and 200),
  description    text not null check (char_length(description) <= 2000),
  status         text not null default 'open'
                   check (status in ('open', 'reviewing', 'resolved', 'dismissed')),
  created_at     timestamptz not null default now(),
  resolved_at    timestamptz,
  check ((status in ('resolved', 'dismissed')) = (resolved_at is not null))
);

-- ---------------------------------------------------------------------------
-- model_registry: metadata of deployed models (written by the API at startup).
-- ---------------------------------------------------------------------------
create table public.model_registry (
  version                 text primary key check (char_length(version) <= 64),
  model_type              text not null,
  dataset                 text not null,
  feature_schema_version  text not null,
  feature_names           text[] not null,
  classes                 text[] not null,
  threshold               double precision not null check (threshold between 0 and 1),
  threshold_high          double precision not null check (threshold_high between 0 and 1),
  metrics                 jsonb not null default '{}'::jsonb,
  trained_at              timestamptz not null,
  deployed_at             timestamptz not null default now(),
  is_active               boolean not null default false
);

-- At most one active model.
create unique index model_registry_one_active on public.model_registry (is_active) where is_active;

-- ---------------------------------------------------------------------------
-- Indexes for dashboard filters.
-- ---------------------------------------------------------------------------
create index request_events_observed_at_idx      on public.request_events (observed_at desc);
create index request_events_website_observed_idx on public.request_events (website_id, observed_at desc);
create index request_events_method_idx           on public.request_events (method);
create index request_events_status_idx           on public.request_events (status_code);
create index request_events_attack_tag_idx       on public.request_events (attack_tag) where attack_tag is not null;
create index predictions_label_idx               on public.predictions (predicted_label);
create index predictions_risk_idx                on public.predictions (risk_level);
create index predictions_created_at_idx          on public.predictions (created_at desc);
create index security_alerts_status_idx          on public.security_alerts (status);
create index security_alerts_created_at_idx      on public.security_alerts (created_at desc);
