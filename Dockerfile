# syntax=docker/dockerfile:1.7
#
# govagent-platform release image. Private: this image is never published to a
# public registry and the package never goes to PyPI.
#
# Layout
#   ui       builds the static console (Next.js export)
#   builder  installs locked, hash-checked dependencies into /opt/venv, CPU-only torch,
#            the spaCy model Presidio needs and the sentence-transformer the SemanticGuard needs
#   runtime  non-root, no compilers or pip, read-only-root-filesystem friendly, offline model cache
#
# Build:  docker build --build-arg VERSION=0.7.0 --build-arg REVISION=$(git rev-parse HEAD) -t govagent-platform:0.7.0 .

ARG PYTHON_IMAGE=python:3.12-slim-bookworm
ARG NODE_IMAGE=node:22-bookworm-slim

FROM ${NODE_IMAGE} AS ui
WORKDIR /ui
COPY ui/package.json ui/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY ui/ ./
ENV NEXT_OUTPUT=export NEXT_TELEMETRY_DISABLED=1
RUN npm run build

FROM ${PYTHON_IMAGE} AS builder
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1
RUN python -m venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH
WORKDIR /build
COPY requirements/ requirements/
# CPU build of torch (the lock file pins the version; the CUDA stack is not needed here).
RUN pip install --no-deps --index-url https://download.pytorch.org/whl/cpu "torch==$(cat requirements/torch-version.txt)"
# Everything else, pinned and hash-verified from poetry.lock.
RUN pip install --require-hashes --no-deps -r requirements/runtime.txt
# spaCy model used by Presidio (PrivacyGuard). Pinned by hash.
RUN printf '%s\n' 'en_core_web_lg @ https://github.com/explosion/spacy-models/releases/download/en_core_web_lg-3.8.0/en_core_web_lg-3.8.0-py3-none-any.whl --hash=sha256:293e9547a655b25499198ab15a525b05b9407a75f10255e405e8c3854329ab63' > model.txt \
    && pip install --require-hashes --no-deps -r model.txt
# Embedding model used by SemanticGuard, baked in so the container never needs the network.
ENV HF_HOME=/opt/hf
RUN python -c "from sentence_transformers import SentenceTransformer; SentenceTransformer('all-MiniLM-L6-v2')"
COPY pyproject.toml README.md CHANGELOG.md ./
COPY govagent_platform govagent_platform
RUN pip install --no-deps .
RUN pip check && pip uninstall -y pip

FROM ${PYTHON_IMAGE} AS runtime
ARG VERSION=0.0.0
ARG REVISION=unknown
LABEL org.opencontainers.image.title="govagent-platform" \
      org.opencontainers.image.description="Private enterprise control plane for govagent (tenants, identity, policy, runtime evaluation, audit)" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.source="https://github.com/thekakodkar/govagent-platform" \
      org.opencontainers.image.licenses="LicenseRef-Proprietary"

RUN groupadd --gid 10001 govagent \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin govagent \
    && install -d -o 10001 -g 10001 -m 0750 /var/lib/govagent-platform

COPY --from=builder /opt/venv /opt/venv
COPY --from=builder /opt/hf /opt/hf
WORKDIR /app
COPY alembic.ini ./alembic.ini
COPY migrations ./migrations
COPY scripts/entrypoint.sh /app/entrypoint.sh
COPY --from=ui /ui/out /app/ui/out
RUN chmod 0555 /app/entrypoint.sh && find /app -type d -exec chmod 0555 {} + && find /app -type f -exec chmod a+r,go-w {} +

ENV PATH=/opt/venv/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    HF_HOME=/opt/hf \
    HF_HUB_OFFLINE=1 \
    TRANSFORMERS_OFFLINE=1 \
    PLATFORM_DATA_DIR=/var/lib/govagent-platform \
    PLATFORM_UI_DIR=/app/ui/out \
    PLATFORM_ALEMBIC_INI=/app/alembic.ini \
    PLATFORM_LLM_PROVIDER=scripted \
    GOVAGENT_DISABLE_AUDIT_LOG=1

USER 10001:10001
EXPOSE 8070
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=15s --timeout=5s --start-period=60s --retries=5 \
    CMD ["python", "-m", "govagent_platform.cli", "healthcheck"]
ENTRYPOINT ["/app/entrypoint.sh"]
