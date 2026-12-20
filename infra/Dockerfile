# aisec image for the lab compose file (infra/docker-compose.lab.yml).
# For a server, use deploy/Containerfile (pinned images and tools, non-root, read-only): docs/DEPLOY.md
FROM ghcr.io/astral-sh/uv:python3.13-bookworm-slim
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
