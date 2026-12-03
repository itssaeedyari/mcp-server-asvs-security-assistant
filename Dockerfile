# syntax=docker/dockerfile:1
# OWASP ASVS security assistant MCP server over stdio.
# The image includes the bundled OWASP ASVS 5.0.0 CSV and mapping files (CC BY-SA 4.0, see NOTICE). It needs no network or write
# access at run time. For audit_directory, mount the project to scan read-only at /workspace. See README.md.

FROM python:3.11-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.12.19 /uv /bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_PROJECT_ENVIRONMENT=/opt/venv
WORKDIR /src
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-install-project --no-editable
COPY README.md LICENSE NOTICE ./
COPY src ./src
RUN uv sync --locked --no-editable

FROM python:3.11-slim
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin appuser && mkdir /workspace
COPY --from=build /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
USER appuser
ENTRYPOINT ["asvs-mcp"]
