# Release image. Installs govagent from PyPI and serves the built console
# from the same origin as the API. It does not copy src/govagent.
FROM node:20-bookworm-slim AS ui
WORKDIR /ui
COPY ui/package.json ui/package-lock.json ./
RUN npm ci
COPY ui/ ./
ENV NEXT_OUTPUT=export
RUN npm run build

FROM python:3.12-slim

WORKDIR /app

RUN pip install --no-cache-dir \
    "govagent[enterprise]>=3.0.3,<3.2.0" \
    "fastapi>=0.100.0" \
    "uvicorn>=0.22.0" \
    "sqlalchemy>=2.0.0" \
    "alembic>=1.13.0" \
    "psycopg[binary]>=3.1.0" \
    "pydantic>=2.0.0" \
    "bcrypt>=4.0.0" \
    "opentelemetry-api>=1.15.0" \
    "opentelemetry-sdk>=1.15.0" \
    && python -m spacy download en_core_web_lg

COPY pyproject.toml README.md CHANGELOG.md /app/platform/
COPY govagent_platform /app/platform/govagent_platform
COPY migrations /app/platform/migrations
COPY alembic.ini /app/platform/alembic.ini
COPY scripts/entrypoint.sh /entrypoint.sh
COPY --from=ui /ui/out /app/platform/ui/out

WORKDIR /app/platform
RUN pip install --no-cache-dir --no-deps . \
    && chmod +x /entrypoint.sh

ENV PLATFORM_LLM_PROVIDER=scripted
ENV PLATFORM_UI_DIR=/app/platform/ui/out
EXPOSE 8070
ENTRYPOINT ["/entrypoint.sh"]
