from __future__ import annotations

from contextlib import asynccontextmanager
import logging
import os
from pathlib import Path
import re

from fastapi import FastAPI, Request
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

from backend.config import get_settings
from backend.database import init_db
from backend.routers import accounts, auth, exports, gateway, login_tasks, novnc_proxy, pool, profiles, settings, share, teams
from backend.services.login_worker import login_queue
from backend.services.profile_service import profile_browser_manager
from backend.services.scheduler import refresh_scheduler
from backend.services.siwc_service import siwc_browser_manager, siwc_task_queue
from backend.version import get_build_info

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"

# Workers write diagnostics through the stdlib logger; without this the root
# logger stays at WARNING and those lines are silently dropped.
logging.basicConfig(
    level=os.getenv("TEAM_RT_LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    login_queue.start()
    siwc_task_queue.start()
    refresh_scheduler.start()
    try:
        yield
    finally:
        refresh_scheduler.stop()
        await siwc_task_queue.stop()
        await login_queue.stop()
        await siwc_browser_manager.cancel_active()
        await profile_browser_manager.close_active()


def create_app() -> FastAPI:
    app = FastAPI(
        title="Team-RT Manager",
        description="ChatGPT Team 席位管理与 AT/RT 自动登录导出管理器",
        version="1.0.0",
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def static_cache_headers(request: Request, call_next):
        response = await call_next(request)
        if request.url.path.startswith("/static/") and response.status_code == 200:
            if request.query_params.get("v"):
                response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
            else:
                response.headers["Cache-Control"] = "no-cache"
        return response

    # Compress JSON/JS/CSS/HTML >= 500B (~8-12x smaller on cross-border links);
    # Starlette's GZipMiddleware skips WebSockets (noVNC /websockify) automatically.
    app.add_middleware(GZipMiddleware, minimum_size=500, compresslevel=6)

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/version")
    def version_info() -> dict[str, str]:
        return get_build_info()

    app.include_router(auth.router)
    app.include_router(accounts.router)
    app.include_router(profiles.router)
    app.include_router(teams.router)
    app.include_router(login_tasks.router)
    app.include_router(exports.router)
    app.include_router(settings.router)
    app.include_router(novnc_proxy.router)
    app.include_router(pool.router)
    app.include_router(share.router)
    app.include_router(gateway.router)

    if FRONTEND_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")

        @app.get("/", include_in_schema=False)
        def serve_index() -> HTMLResponse:
            build = get_build_info()["build"]
            html = (FRONTEND_DIR / "index.html").read_text(encoding="utf-8")
            # Auto-bust browser cache for styles.css & app.js on every code change
            html = re.sub(r"(/static/(?:styles\.css|app\.js))\?v=[^\"']+", rf"\1?v={build}", html)
            return HTMLResponse(content=html, headers={"Cache-Control": "no-cache"})

        @app.get("/pool", include_in_schema=False)
        def serve_pool() -> HTMLResponse:
            build = get_build_info()["build"]
            html = (FRONTEND_DIR / "pool.html").read_text(encoding="utf-8")
            html = re.sub(r"(/static/(?:styles\.css|pool\.css|pool\.js))\?v=[^\"']+", rf"\1?v={build}", html)
            return HTMLResponse(content=html, headers={"Cache-Control": "no-cache"})

        @app.get("/share", include_in_schema=False)
        def serve_share() -> HTMLResponse:
            build = get_build_info()["build"]
            html = (FRONTEND_DIR / "share.html").read_text(encoding="utf-8")
            html = re.sub(r"(/static/(?:styles\.css|pool\.css|share\.css|share\.js))\?v=[^\"']+", rf"\1?v={build}", html)
            return HTMLResponse(content=html, headers={"Cache-Control": "no-cache"})

    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn

    cfg = get_settings()
    uvicorn.run("backend.main:app", host=cfg.host, port=cfg.port, reload=False)
