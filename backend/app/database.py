"""
Database setup: SQLAlchemy engine, session factory, model base class and the
``get_db`` dependency used by routes.

Tables are created at startup (see ``main.py``) from every model class that
inherits from :class:`Base`.
"""

from collections.abc import Iterator

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import settings


def _engine_options(url: str) -> dict:
    """Extra engine options: SQLite threading, or a small, self-healing pool for Postgres."""
    if url.startswith("postgresql"):
        # Serverless instances sleep and wake; check each pooled connection before use
        # and replace it after 5 minutes, so a connection closed by Neon is never handed out.
        return {"pool_pre_ping": True, "pool_recycle": 300, "pool_size": 5, "max_overflow": 5}
    if not url.startswith("sqlite"):
        return {}
    # FastAPI may use a session from a different thread than the one that opened it.
    options: dict = {"connect_args": {"check_same_thread": False}}
    if url in ("sqlite://", "sqlite:///:memory:"):
        # An in-memory database lives inside one connection, so share that one
        # connection everywhere (used by the tests).
        options["poolclass"] = StaticPool
    return options


engine = create_engine(settings.db_url, **_engine_options(settings.db_url))
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


class Base(DeclarativeBase):
    """Base class for all ORM models (one subclass = one table)."""


def get_db() -> Iterator[Session]:
    """FastAPI dependency: open a database session for one request, then close it."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
