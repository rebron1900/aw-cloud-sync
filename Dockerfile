# aw-cloud-sync: ingress + ledger + DuckDB projection + web UI/API in one process.
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    AWCS_CONFIG=/run/secrets/awcs_config

RUN groupadd --gid 10002 awcs \
 && useradd --uid 10002 --gid 10002 --home-dir /nonexistent \
      --shell /usr/sbin/nologin awcs

WORKDIR /app
COPY src /app/src
COPY webui-v1 /app/webui-v1
COPY deploy/healthcheck.py /app/healthcheck.py

# The data directory is a host bind mount in compose; ownership is fixed by
# the one-shot `init-perms` service before this container starts.
RUN mkdir -p /var/lib/aw-cloud-sync \
 && chown 10002:10002 /var/lib/aw-cloud-sync

USER 10002:10002
EXPOSE 8443 5602

HEALTHCHECK --interval=30s --timeout=6s --start-period=15s --retries=3 \
    CMD ["python3", "/app/healthcheck.py"]

ENTRYPOINT ["python3", "-m", "aw_cloud_sync.service"]
CMD ["serve-r5"]
