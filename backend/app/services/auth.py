"""
Registration and sign-in, with a TEMPORARY lockout after repeated failures (Lab 03).

Rules:
* A wrong username and a wrong password give exactly the same error and take
  the same time (a throw-away Argon2 check runs for unknown usernames), so an
  attacker cannot tell which usernames exist.
* After 5 consecutive failures a username is locked for 5 minutes. The lock is
  temporary: it is never extended by further attempts, and when it ends the
  failure count starts again from zero. A successful sign-in also resets it.
* Usernames that do not exist are counted and locked in exactly the same way,
  so the lockout cannot be used to discover accounts either.
"""

import math
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.user import LoginAttempt, User
from app.security.passwords import hash_password, needs_rehash, password_problems, spend_verify_time, verify_password

LOCKOUT_THRESHOLD = 5
LOCKOUT_MINUTES = 5
MAX_LOGIN_FIELD = 64        # longer usernames cannot exist (max 32), so they are never tracked
MAX_LOGIN_PASSWORD = 1024

GENERIC_LOGIN_ERROR = "Invalid username or password."
LOCKED_ERROR = "Too many failed sign-in attempts. Please wait a few minutes and try again."


class LoginFailed(Exception):
    """Wrong username or password — deliberately not saying which."""


class AccountLocked(Exception):
    """Too many recent failures for this username; try again after ``retry_after`` seconds."""

    def __init__(self, retry_after: int) -> None:
        super().__init__(LOCKED_ERROR)
        self.retry_after = retry_after


class UsernameTaken(Exception):
    """Registration with a username that already exists."""


def utc_now() -> datetime:
    """The current time in UTC. Tests replace this to "travel in time"."""
    return datetime.now(timezone.utc)


def _as_utc(moment: datetime) -> datetime:
    # SQLite returns stored datetimes without a timezone; they are always UTC.
    return moment.astimezone(timezone.utc) if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def normalize_username(username: str) -> str:
    """Usernames are case-insensitive: compare and store them in lowercase."""
    return username.strip().lower()


def register_user(db: Session, username: str, password: str) -> User:
    """Create an account with an Argon2id password hash.

    Raises:
        ValueError: if the password breaks the password policy.
        UsernameTaken: if the username is already registered.
    """
    name = normalize_username(username)
    problems = password_problems(password, name)
    if problems:
        raise ValueError(" ".join(problems))
    if db.scalar(select(User).where(User.username == name)) is not None:
        raise UsernameTaken()
    user = User(username=name, password_hash=hash_password(password))
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def authenticate(db: Session, username: str, password: str) -> User:
    """Check a username and password, applying the temporary lockout.

    Raises:
        AccountLocked: if the username is currently locked.
        LoginFailed: for a wrong username OR a wrong password (same error for both).
    """
    name = normalize_username(username)
    if not name or len(name) > MAX_LOGIN_FIELD or len(password) > MAX_LOGIN_PASSWORD:
        spend_verify_time(password[:MAX_LOGIN_PASSWORD])
        raise LoginFailed()

    now = utc_now()
    attempt = db.get(LoginAttempt, name)
    if attempt is not None and attempt.locked_until is not None:
        locked_until = _as_utc(attempt.locked_until)
        if locked_until > now:
            raise AccountLocked(retry_after=math.ceil((locked_until - now).total_seconds()))
        # The lock has expired: the username gets a fresh set of attempts.
        attempt.failed_count = 0
        attempt.locked_until = None

    user = db.scalar(select(User).where(User.username == name))
    if user is None:
        spend_verify_time(password)     # same work as a real check, so timing reveals nothing
        password_ok = False
    else:
        password_ok = verify_password(password, user.password_hash)

    if not password_ok:
        if attempt is None:
            attempt = LoginAttempt(username=name, failed_count=0)
            db.add(attempt)
        attempt.failed_count += 1
        if attempt.failed_count >= LOCKOUT_THRESHOLD:
            attempt.locked_until = now + timedelta(minutes=LOCKOUT_MINUTES)
        db.commit()
        raise LoginFailed()

    if attempt is not None:
        db.delete(attempt)              # success clears the failure count
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
    db.commit()
    return user
