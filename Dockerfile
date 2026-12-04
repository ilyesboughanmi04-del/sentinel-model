# Sentinel API image (Railway). Build context: repository root, because the API
# imports the shared feature package `sentinel_features`.
FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/srv

WORKDIR /srv/backend
COPY backend/requirements.txt .
RUN pip install -r requirements.txt

COPY sentinel_features /srv/sentinel_features
COPY backend/app ./app
COPY backend/artifacts ./artifacts

RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin sentinel
USER sentinel

EXPOSE 8000
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers --forwarded-allow-ips='*' --no-server-header"]
