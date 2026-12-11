FROM python:3.12-slim

# Docker CLI: lets VibeProxyUI start/stop/reload the haproxy container and run `haproxy -c` inside it.
COPY --from=docker:cli /usr/local/bin/docker /usr/local/bin/docker
# socat + ssh client: only needed for remote (SSH) HAProxy hosts that use a unix runtime socket.
RUN apt-get update && apt-get install -y --no-install-recommends socat openssh-client \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY vibeproxyui ./vibeproxyui
# Default haproxy.cfg: copied into an empty config volume on first start (see _ensure_default_config).
COPY haproxy/haproxy.cfg ./defaults/haproxy.cfg

# Database: PostgreSQL via DATABASE_URL or PGHOST/PGUSER/PGPASSWORD/PGDATABASE (see docker-compose.yml).
# /data holds files only: the ACME account, certbot lineage and challenge files.
ENV VIBEPROXYUI_DATA_DIR=/data \
    VIBEPROXYUI_DEFAULT_CERT_DIR=/usr/local/etc/haproxy/certs \
    VIBEPROXYUI_DEFAULT_CONFIG=/app/defaults/haproxy.cfg \
    VIBEPROXYUI_PORT=8080 \
    PYTHONUNBUFFERED=1
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --start-interval=2s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8080/healthz')" || exit 1
# The release workflow passes the GitHub release tag (v1.2.3 → 1.2.3). Last, so it doesn't bust the layer cache.
ARG VERSION=dev
ENV VIBEPROXYUI_VERSION=$VERSION
LABEL org.opencontainers.image.source="https://github.com/bmmiller/vibeproxy-ui"       org.opencontainers.image.title="VibeProxyUI"       org.opencontainers.image.version="$VERSION"       org.opencontainers.image.licenses="MIT"
CMD ["python", "-m", "vibeproxyui"]
