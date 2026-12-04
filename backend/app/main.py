"""Sentinel API: authenticated ingestion, ML inference and dashboard reads."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from .api import events, health, read
from .api.errors import install_error_handlers
from .core.config import Settings
from .core.ratelimit import TokenBucket
from .services.inference import ModelLoadError, ModelService
from .services.store import StoreError, SupabaseStore

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("sentinel")


def init_state(app: FastAPI, settings: Settings, store=None) -> None:
    app.state.settings = settings
    app.state.ingest_bucket = TokenBucket(settings.ingest_rate_per_minute)
    app.state.read_bucket = TokenBucket(settings.read_rate_per_minute)
    app.state.model_error = None
    try:
        app.state.model = ModelService.load(settings.model_dir)
        log.info("model %s loaded", app.state.model.version)
    except ModelLoadError as exc:
        app.state.model = None
        app.state.model_error = str(exc)
        log.error("model not loaded: %s", exc)
    if store is not None:
        app.state.store = store
    elif settings.database_configured:
        app.state.store = SupabaseStore(settings.supabase_url, settings.supabase_service_role_key, settings.db_timeout_s)
    else:
        app.state.store = None
        log.warning("database not configured")
    if not settings.ingestion_configured:
        log.warning("SENTINEL_INGEST_SECRET missing or too short: ingestion will reject all events")


@asynccontextmanager
async def lifespan(app: FastAPI):
    if not getattr(app.state, "settings", None):
        init_state(app, Settings.from_env())
    if app.state.model is not None and isinstance(app.state.store, SupabaseStore):
        try:
            await app.state.store.register_model(app.state.model.meta)
            log.info("model registered in model_registry")
        except StoreError:
            log.warning("could not register model metadata (continuing)")
    yield
    if isinstance(app.state.store, SupabaseStore):
        await app.state.store.close()


def create_app(settings: Settings | None = None, store=None) -> FastAPI:
    settings = settings or Settings.from_env()
    app = FastAPI(
        title="Sentinel API",
        version="1.0.0",
        description="Receives signed MiniShop telemetry, classifies requests and stores results in Supabase.",
        lifespan=lifespan,
    )
    init_state(app, settings, store)
    install_error_handlers(app)

    if settings.allowed_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.allowed_origins,
            allow_methods=["GET"],
            allow_headers=["Content-Type"],
            allow_credentials=False,
            max_age=600,
        )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    app.include_router(health.router)
    app.include_router(events.router)
    app.include_router(read.router)
    return app


app = create_app()
