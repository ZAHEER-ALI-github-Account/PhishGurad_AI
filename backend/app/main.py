"""
PhishGuard AI — FastAPI application entry point.

Run from the ``backend`` folder:
    uvicorn app.main:app --reload
Interactive API docs: http://127.0.0.1:8000/docs
"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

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


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    """Refuse to start with unsafe secrets, then create any missing database tables."""
    problems = check_settings(settings)
    if problems:
        raise RuntimeError("PhishGuard AI cannot start:\n- " + "\n- ".join(problems))
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(
    title=APP_NAME,
    version=APP_VERSION,
    description="Intelligent cybersecurity platform covering the 13 SMIU Information Security labs.",
    lifespan=lifespan,
)

register_error_handlers(app)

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
