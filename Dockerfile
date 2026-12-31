FROM python:3.11-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    RAGGATE_HOST=0.0.0.0 \
    RAGGATE_PORT=8000 \
    RAGGATE_CHROMA_DIR=/data/chroma \
    RAGGATE_DB_PATH=/data/audit.db \
    RAGGATE_JSONL_PATH=/data/events.jsonl \
    RAGGATE_ARTIFACTS_DIR=/app/artifacts

COPY pyproject.toml README.md THREAT_MODEL.md ./
COPY src ./src
COPY policies ./policies
COPY fixtures ./fixtures
COPY web ./web

RUN pip install --no-cache-dir -e . && \
    mkdir -p /data /app/artifacts && \
    raggate bench --output-dir /app/artifacts

EXPOSE 8000

CMD ["raggate", "proxy", "--host", "0.0.0.0", "--port", "8000"]
