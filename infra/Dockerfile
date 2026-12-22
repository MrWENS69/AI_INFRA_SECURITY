# aisec image for the lab compose file (infra/docker-compose.lab.yml).
# For a server, use deploy/Containerfile (pinned images and tools, non-root, read-only): docs/DEPLOY.md
# pinned like deploy/Containerfile: uv moves with the workflows' uv (scripts/update_pins.py), Python with Dependabot
FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM docker.io/library/python:3.13-slim-bookworm@sha256:e7eb637a371cde6969075753238611dfda78dc9eeea4b5790708ebf4f1addee7
COPY --from=uv /uv /uvx /bin/
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PROJECT_ENVIRONMENT=/app/.venv
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --locked --no-install-project --no-dev --extra anthropic
COPY aisec ./aisec
COPY agents ./agents
COPY lab ./lab
COPY policies ./policies
COPY config ./config
RUN uv sync --locked --no-dev --extra anthropic && useradd -m aisec && chown -R aisec /app
USER aisec
ENTRYPOINT ["uv", "run", "--no-sync", "aisec"]
CMD ["--help"]
