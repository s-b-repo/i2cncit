# syntax=docker/dockerfile:1
#
# i2cncit control server.
#
# Build:
#   docker build -t i2cncit .
#
# Run:
#   docker run -d --name i2cncit \
#     -p 127.0.0.1:8080:8080 \
#     -e C2_TOKEN="$(python3 -c 'import secrets;print(secrets.token_urlsafe(32))')" \
#     -e C2_MASTER_KEY="$(python3 -c 'import secrets,base64;print(base64.b64encode(secrets.token_bytes(32)).decode())')" \
#     -e C2_SECRET_KEY="$(python3 -c 'import secrets;print(secrets.token_urlsafe(32))')" \
#     -v i2cncit-data:/data \
#     i2cncit
#
# Note the bind address: 127.0.0.1 on the host, not 0.0.0.0. See docs/DEPLOY.md.

# Digest-pinned base image (supply-chain audit F12): a moving multi-arch tag
# can change under a rebuild without review. Dependabot (docker ecosystem, see
# .github/dependabot.yml) opens the PR when a newer digest is available.
FROM python:3.15-slim-bookworm@sha256:498829c717b1e59fc42f0e7865eafe4e04ca0f70a3769d4ae70ba218df54507c AS base

# Curl is the documented health probe. Tini reaps children so the supervisor
# does not accumulate zombies across a long engagement.
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl tini \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Dependencies are copied and installed as their own layer so a source change
# does not invalidate the (slow) dependency build.
COPY requirements.txt ./
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

COPY i2cncit/ ./i2cncit/
COPY pcnc.py cli.py gui.py version.txt ./

# Runs as an unprivileged user. /data is the only writable path, and it holds
# the database, the rosters, the audit trail and the scope file.
RUN useradd --create-home --uid 10001 i2cncit \
    && mkdir -p /data \
    && chown -R i2cncit:i2cncit /data /app

USER i2cncit

# The database, the rosters, the audit trail and the scope file all live here
# rather than in the image, so a rebuild never loses engagement state.
ENV C2_DB=/data/i2cncit.db \
    C2_BOT_FILE=/data/bots.txt \
    C2_COMMAND_FILE=/data/commands.json \
    C2_SHARED_DIR=/data/shared_bots \
    C2_MAGNET_FILE=/data/magnet_links.txt \
    C2_SCOPE_FILE=/data/scope.json \
    C2_AUDIT_FILE=/data/audit.log \
    C2_HOST=0.0.0.0 \
    C2_PORT=8080 \
    C2_LOG_LEVEL=INFO \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/ >/dev/null || exit 1

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["python3", "pcnc.py"]
