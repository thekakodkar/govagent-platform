"""ASGI factory. The UI is served from this origin when PLATFORM_UI_DIR is set.

No CORS middleware is installed. Browsers use same-origin HttpOnly cookies.
"""

from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse

from govagent_platform import __version__
from govagent_platform.api.platform_admin import router as platform_router
from govagent_platform.api.runtime import router as runtime_router
from govagent_platform.api.tenant_admin import router as tenant_router
from govagent_platform.config import get_settings


def _ui_dir() -> Path | None:
    raw = os.environ.get("PLATFORM_UI_DIR", "").strip()
    if not raw:
        return None
    path = Path(raw)
    if not path.is_dir():
        return None
    return path


def _ui_file(root: Path, full_path: str) -> Path | None:
    relative = full_path.strip("/")
    if relative.startswith("platform/v1") or relative.startswith("tenant/v1"):
        return None
    if ".." in Path(relative).parts:
        return None
    if not relative:
        candidate = root / "index.html"
        return candidate if candidate.is_file() else None
    direct = root / relative
    if direct.is_file():
        return direct
    index = root / relative / "index.html"
    if index.is_file():
        return index
    html = root / f"{relative}.html"
    if html.is_file():
        return html
    fallback = root / "index.html"
    return fallback if fallback.is_file() else None


def create_app() -> FastAPI:
    get_settings(require_secret=True)
    app = FastAPI(title="govagent-platform", version=__version__)
    app.include_router(platform_router)
    app.include_router(tenant_router)
    app.include_router(runtime_router)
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
