# aw-cloud-sync: ingress + ledger + DuckDB projection + web UI/API in one process.
# The frontend is the unmodified aw-webui, built from a pinned commit. Keeping
# the build here means `docker build` produces an image whose UI works with no
# extra volume; `api.webui_dist` can still point somewhere else.
FROM node:22-bookworm-slim AS webui
ARG AW_WEBUI_COMMIT=db9da79
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
RUN git clone https://github.com/ActivityWatch/aw-webui /src \
 && cd /src && git checkout ${AW_WEBUI_COMMIT}
RUN cd /src && corepack enable && yarn install --frozen-lockfile && yarn build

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
COPY deploy/healthcheck.py /app/healthcheck.py
COPY --from=webui /src/dist /app/webui-dist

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
