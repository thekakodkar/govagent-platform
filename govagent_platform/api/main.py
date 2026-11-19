"""ASGI factory. The UI is served from this origin when PLATFORM_UI_DIR is set.

No CORS middleware is installed: browsers use same-origin cookies and a write
from another origin is refused by the CSRF origin check. Add an origin to
``PLATFORM_ALLOWED_ORIGINS`` only if a separate front end must call the API.
"""

from __future__ import annotations

import asyncio
import logging
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse

from govagent_platform import __version__
from govagent_platform.api.billing_public import router as billing_public_router
from govagent_platform.api.health import router as health_router
from govagent_platform.api.middleware import PlatformMiddleware
from govagent_platform.api.packs import router as packs_router
from govagent_platform.api.platform_admin import router as platform_router
from govagent_platform.api.platform_licenses import router as platform_licenses_router
from govagent_platform.api.runtime import router as runtime_router
from govagent_platform.api.tenant_admin import router as tenant_router
from govagent_platform.config import get_settings
from govagent_platform.db import begin_platform, get_session_factory, reset_engine
from govagent_platform.observability import configure_logging, configure_tracing

logger = logging.getLogger("govagent_platform")


def _ui_dir() -> Path | None:
    raw = os.environ.get("PLATFORM_UI_DIR", "").strip()
    if not raw:
        return None
    path = Path(raw)
    if not path.is_dir():
        return None
    return path


_API_PREFIXES = ("platform/v1", "tenant/v1", "healthz", "readyz", "version", "metrics")


def _ui_file(root: Path, full_path: str) -> Path | None:
    relative = full_path.strip("/")
    if any(relative == prefix or relative.startswith(prefix + "/") for prefix in _API_PREFIXES):
        return None
    root_resolved = root.resolve()
    for candidate in (root / relative, root / relative / "index.html", root / f"{relative}.html"):
        resolved = candidate.resolve()
        if (root_resolved in resolved.parents or resolved == root_resolved) and resolved.is_file():
            return resolved
    if not relative:
        return None
    fallback = root / "index.html"
    return fallback if fallback.is_file() else None


def _checkin_once() -> str:
    from govagent_platform.services.licensing import run_checkin

    with get_session_factory()() as session:
        begin_platform(session)
        try:
            outcome = run_checkin(session)
            session.commit()
        except Exception:
            session.rollback()
            logger.exception("license check-in crashed; the grace period applies")
            return "failed"
    return outcome


async def _checkin_loop(interval_hours: int) -> None:
    """Self-hosted only: phone home once a day. A failure never stops the app."""

    while True:
        outcome = await asyncio.to_thread(_checkin_once)
        logger.info("license check-in", extra={"outcome": outcome})
        await asyncio.sleep(interval_hours * 3600)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    tracing = configure_tracing(__version__)
    try:
        from govagent import __version__ as library_version
    except ImportError:  # pragma: no cover - the library is a hard dependency
        library_version = "unknown"
    logger.info(
        "startup",
        extra={
            "platform_version": __version__,
            "govagent_version": library_version,
            "environment": settings.environment,
            "otlp_tracing": tracing,
            "deployment": settings.deployment,
            "docs": settings.enable_docs,
            "metrics": settings.metrics_enabled,
            "origin_lock": bool(settings.origin_secret),
        },
    )
    if settings.is_production and not settings.origin_secret:
        logger.warning(
            "origin lock is off; the API accepts requests that skip the proxy",
            extra={"event": "origin_lock.off"},
        )
    checkin = None
    if settings.deployment == "self_hosted" and settings.license_server_url:
        checkin = asyncio.create_task(_checkin_loop(settings.license_checkin_hours))
    yield
    if checkin is not None:
        checkin.cancel()
    logger.info("shutdown: closing database pool")
    reset_engine()


def create_app() -> FastAPI:
    settings = get_settings(require_secret=True)
    configure_logging(settings)
    # The platform stores executions in its own tables. Keep the library from also
    # appending every run to a JSONL file inside the container.
    os.environ.setdefault("GOVAGENT_DISABLE_AUDIT_LOG", "1")
    app = FastAPI(
        title="govagent-platform",
        version=__version__,
        lifespan=lifespan,
        docs_url="/docs" if settings.enable_docs else None,
        redoc_url="/redoc" if settings.enable_docs else None,
        openapi_url="/openapi.json" if settings.enable_docs else None,
    )
    app.add_middleware(PlatformMiddleware, settings=settings)
    app.include_router(health_router)
    app.include_router(platform_router)
    app.include_router(tenant_router)
    app.include_router(runtime_router)
    app.include_router(packs_router)
    app.include_router(platform_licenses_router)
    app.include_router(billing_public_router)
    ui_root = _ui_dir()
    if ui_root is not None:

        @app.get("/", include_in_schema=False)
        @app.get("/{full_path:path}", include_in_schema=False)
        def console(full_path: str = ""):
            target = _ui_file(ui_root, full_path)
            if target is None:
                raise HTTPException(status_code=404, detail="Not found")
            return FileResponse(target)

    return app
