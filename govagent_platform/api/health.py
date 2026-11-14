"""Liveness, readiness, version and metrics endpoints. None of them need a session."""

from __future__ import annotations

import hmac
import logging
import os
from functools import lru_cache
from pathlib import Path

from fastapi import APIRouter, Header, HTTPException, Response
from fastapi.responses import JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from sqlalchemy import text

from govagent_platform import __version__
from govagent_platform.config import get_settings
from govagent_platform.db import get_engine
from govagent_platform.observability import REGISTRY

logger = logging.getLogger("govagent_platform.health")
router = APIRouter(tags=["operations"])


def _library_version() -> str:
    from govagent import __version__ as library_version

    return str(library_version)


@lru_cache(maxsize=1)
def migration_heads() -> tuple[str | None, frozenset[str]]:
    """Head revision and every known revision, or ``(None, empty)`` when migrations are not on disk."""

    from alembic.config import Config
    from alembic.script import ScriptDirectory

    candidates = [os.environ.get("PLATFORM_ALEMBIC_INI", ""), str(Path(__file__).resolve().parents[2] / "alembic.ini")]
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            config = Config(candidate)
            config.set_main_option("script_location", str(Path(candidate).parent / "migrations"))
            script = ScriptDirectory.from_config(config)
            return script.get_current_head(), frozenset(rev.revision for rev in script.walk_revisions())
    return None, frozenset()


@router.get("/healthz", include_in_schema=False)
def liveness() -> dict[str, str]:
    """The process is up. Never touches the database, so a database outage does not restart pods."""

    return {"status": "ok"}


@router.get("/readyz")
def readiness() -> JSONResponse:
    """Ready when the database answers and the schema is not behind this build."""

    checks: dict[str, str] = {}
    ready = True
    try:
        with get_engine().connect() as connection:
            connection.execute(text("SELECT 1"))
            checks["database"] = "ok"
            head, known = migration_heads()
            try:
                current = connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one_or_none()
            except Exception:  # noqa: BLE001 - table missing or not readable: schema is not migrated
                current = None
                connection.rollback()
            checks["schema_revision"] = current or "unknown"
            if head is not None:
                if current is None:
                    checks["schema"] = "not_migrated"
                    ready = False
                elif current == head or current not in known:
                    checks["schema"] = "ok" if current == head else "newer_than_build"
                else:
                    checks["schema"] = "behind"
                    ready = False
    except Exception as exc:  # noqa: BLE001
        logger.warning("readiness check failed", extra={"error": type(exc).__name__})
        checks["database"] = "unavailable"
        ready = False
    body = {"status": "ready" if ready else "not_ready", "checks": checks}
    return JSONResponse(body, status_code=200 if ready else 503)


@router.get("/version")
def version() -> dict[str, str]:
    return {
        "platform": __version__,
        "govagent": _library_version(),
        "environment": get_settings().environment,
    }


@router.get("/metrics", include_in_schema=False)
def metrics(authorization: str | None = Header(default=None)) -> Response:
    settings = get_settings()
    if not settings.metrics_enabled:
        raise HTTPException(status_code=404, detail="Not found")
    if settings.metrics_token:
        supplied = (authorization or "").removeprefix("Bearer ").strip()
        if not hmac.compare_digest(supplied, settings.metrics_token):
            raise HTTPException(status_code=401, detail="Authentication required")
    return Response(generate_latest(REGISTRY), media_type=CONTENT_TYPE_LATEST)
