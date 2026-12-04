# Deployment

| Component | Platform | Source |
|---|---|---|
| MiniShop | Vercel | github.com/lyes007/demo-site-ecom |
| Sentinel Dashboard | Vercel | github.com/lyes007/sentinel |
| Sentinel API + model | Railway | this repository (`Dockerfile` at the root) |
| Database + Realtime | Supabase | `database/*.sql` |

## 1. Supabase

Run `database/01_schema.sql` … `04_seed.sql` in the SQL editor, then
`node database/verify_public_access.mjs <SUPABASE_URL> <PUBLISHABLE_KEY>`.

## 2. Railway (API)

1. **New Project → Deploy from GitHub repo →** `sentinel-model`. Railway reads `railway.json`:
   it builds the root `Dockerfile` and uses `/health` as the deploy health check.
2. **Variables** (service → Variables):

   | Variable | Value |
   |---|---|
   | `SUPABASE_URL` | `https://<project>.supabase.co` |
   | `SUPABASE_SERVICE_ROLE_KEY` | Supabase → Project Settings → API keys → `service_role` (secret) |
   | `SENTINEL_INGEST_SECRET` | 64 hex chars, same value as on MiniShop |
   | `SENTINEL_WEBSITE_SLUG` | `minishop` |
   | `ALLOWED_ORIGINS` | the dashboard URL (add it after Phase 6), e.g. `https://sentinel-xxx.vercel.app` |
   | `MODEL_DIR` | `artifacts` |

3. **Networking → Generate Domain** to get a public `https://….up.railway.app` URL.
4. Verify:
   - `GET /health` returns `{"status":"ok", "model_version":"sentinel-hgb-1.0.0"}`
   - `GET /health/ready` returns `200` with `model`, `database` and `ingestion` all `ok: true`
   - `model_registry` in Supabase contains the active model row (written at startup)

The secret and the service-role key exist only as Railway variables. They are never committed
and never logged.

## 3. MiniShop (Vercel)

Project → Settings → Environment Variables (Production), all server-only (no `NEXT_PUBLIC_`):

| Variable | Value |
|---|---|
| `SENTINEL_ENABLED` | `true` |
| `SENTINEL_API_URL` | the Railway URL (`https://…`); the agent refuses plain HTTP |
| `SENTINEL_INGEST_SECRET` | same value as Railway |

Redeploy after changing variables.

## Rotating the ingestion secret

Generate a new value (`python -c "import secrets; print(secrets.token_hex(32))"`), set it on Railway
and Vercel, and redeploy both. Events signed with the old secret are rejected with `401`, and
MiniShop keeps serving visitors in the meantime.

## Local development

```bash
# API (from sentinel modeling/backend, with backend/.env filled in)
set -a; . ./.env; set +a
PYTHONPATH=.. ../.venv/Scripts/python -m uvicorn app.main:app --port 8000
# MiniShop pointed at it
SENTINEL_ENABLED=true SENTINEL_API_URL=http://localhost:8000 npm run dev
```
