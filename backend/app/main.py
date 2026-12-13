"""
PhishGuard AI — FastAPI application entry point.

Run from the ``backend`` folder:
    uvicorn app.main:app --reload
Interactive API docs: http://127.0.0.1:8000/docs
"""

import threading
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.exc import SQLAlchemyError
from starlette.types import ASGIApp, Receive, Scope, Send

from app import models  # noqa: F401  (registers every table on Base.metadata)
from app.config import APP_NAME, APP_VERSION, check_settings, settings
from app.database import Base, engine
from app.errors import register_error_handlers
from app.routes import auth, crypto, dashboard, digital, password, scanner, system
from app.security.limits import BodySizeLimitMiddleware, keep_uploads_in_memory

#: Routes with their own upload limit; every other route uses PG_MAX_UPLOAD_MB.
ROUTE_UPLOAD_LIMITS = {"/api/scanner/file": settings.scanner_max_upload_bytes}

# Uploaded files stay in memory (never in a temp file on disk) up to the largest allowed size;
# the size limits below make sure nothing bigger is ever read.
keep_uploads_in_memory(max(settings.max_upload_bytes, *ROUTE_UPLOAD_LIMITS.values()))


_ready = False
_ready_lock = threading.Lock()


def prepare(force: bool = False) -> None:
    """Refuse to run with unsafe secrets, then create any missing database tables.

    Runs once per process, or every time with ``force`` (each real server startup)."""
    global _ready
    if _ready and not force:
        return
    with _ready_lock:
        if _ready and not force:
            return
        problems = check_settings(settings)
        if problems:
            raise RuntimeError("PhishGuard AI cannot start:\n- " + "\n- ".join(problems))
        try:
            Base.metadata.create_all(bind=engine)
        except SQLAlchemyError:
            # Two serverless instances starting together may both try to create a table;
            # the loser fails here, but the tables exist. A real problem shows up on the next query.
            pass
        _ready = True


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    """Local servers (uvicorn) prepare at startup."""
    prepare(force=True)
    yield


app = FastAPI(
    title=APP_NAME,
    version=APP_VERSION,
    description="Intelligent cybersecurity platform covering the 13 SMIU Information Security labs.",
    lifespan=lifespan,
)

register_error_handlers(app)


class PrepareOnFirstRequest:
    """Vercel Functions may skip the startup hook, so prepare on the first request instead.

    Plain ASGI (not @app.middleware) so the request body stream is passed through untouched."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and not _ready:
            prepare()
        await self.app(scope, receive, send)


app.add_middleware(PrepareOnFirstRequest)


# Middleware added last runs first: CORS wraps the size limit, so even a 413 has CORS headers.
app.add_middleware(
    BodySizeLimitMiddleware,
    default_upload_bytes=settings.max_upload_bytes,
    route_upload_bytes=ROUTE_UPLOAD_LIMITS,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    # Lets the browser read the file name of encrypted / decrypted file downloads.
    expose_headers=["Content-Disposition"],
)

app.include_router(system.router)
app.include_router(dashboard.router)
app.include_router(auth.router)
app.include_router(password.router)
app.include_router(digital.router)
app.include_router(scanner.router)
app.include_router(crypto.router)
