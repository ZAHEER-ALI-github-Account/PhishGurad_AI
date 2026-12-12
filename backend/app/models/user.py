"""
User accounts and failed-login tracking (Lab 03).

Passwords are never stored — only their Argon2id hash
(see ``app.security.passwords``).
"""

from datetime import datetime, timezone

from sqlalchemy import DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    """A registered user. ``username`` is stored in lowercase."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    # Argon2id hash in PHC format, e.g. "$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>".
    password_hash: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now)


class LoginAttempt(Base):
    """Consecutive failed sign-ins for one username, and when its temporary lock ends.

    Rows exist for usernames that do NOT belong to an account too, so a locked
    username looks exactly the same whether or not the account exists — the
    lockout cannot be used to discover usernames.
    """

    __tablename__ = "login_attempts"

    username: Mapped[str] = mapped_column(String(64), primary_key=True)
    failed_count: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
