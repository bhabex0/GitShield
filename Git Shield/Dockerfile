# syntax=docker/dockerfile:1

FROM python:3.12-slim AS builder

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc \
    && rm -rf /var/lib/apt/lists/*

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:${PATH}"

COPY requirements.txt /tmp/requirements.txt
RUN pip install --upgrade pip \
    && pip install -r /tmp/requirements.txt


FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:${PATH}" \
    DATABASE_URL="sqlite:////app/data/gitshield.db" \
    DATA_DIR="/app/data" \
    LOG_DIR="/app/logs" \
    REPORTS_DIR="/app/reports" \
    GITSHIELD_CONFIG="/app/src/config.example.yaml" \
    DEMO_MODE="false"

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends libgomp1 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 gitshield \
    && useradd --uid 10001 --gid gitshield --no-create-home --shell /usr/sbin/nologin gitshield \
    && mkdir -p /app/data /app/logs /app/reports \
    && chown -R gitshield:gitshield /app/data /app/logs /app/reports

COPY --from=builder /opt/venv /opt/venv
COPY src/ /app/src/
COPY sql/ /app/sql/

USER 10001:10001

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=3)"

CMD ["sh", "-c", "python -m src.main --init-db && exec python -m uvicorn src.dashboard.app:app --host 0.0.0.0 --port 8080"]
