"""
Password hashing for user accounts (Lab 03).

Passwords are stored only as Argon2id hashes — the winner of the Password
Hashing Competition and the current OWASP recommendation. Each hash has its
own random salt and costs 64 MiB of memory and three passes to compute, so
guessing passwords from a stolen database is slow and expensive.

The hash is a self-describing string in PHC format:
    $argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>
"""

import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from app.labs.lab03_passwords import is_common_password

MIN_PASSWORD_LENGTH = 10
MAX_PASSWORD_LENGTH = 128

#: argon2-cffi's defaults are RFC 9106's low-memory profile: Argon2id, 64 MiB, t=3, p=4.
_hasher = PasswordHasher()
_dummy_hash: str | None = None


def hash_password(password: str) -> str:
    """Return the Argon2id hash of a password (a new random salt every time)."""
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """True if the password matches the stored hash. Never raises for a wrong password."""
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    """True if the hash was made with weaker settings than today's (upgrade it at next login)."""
    return _hasher.check_needs_rehash(password_hash)


def spend_verify_time(password: str) -> None:
    """Do a full, throw-away Argon2 verification.

    Used when the username does not exist, so a wrong username takes as long as
    a wrong password and response timing cannot reveal which accounts exist.
    """
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = _hasher.hash(secrets.token_urlsafe(16))
    verify_password(password, _dummy_hash)


def password_problems(password: str, username: str) -> list[str]:
    """Reasons a new password is not acceptable (empty list = acceptable).

    Follows NIST SP 800-63B: a minimum length and a check against common
    passwords, instead of forced "one symbol, one digit" composition rules.
    """
    problems = []
    if len(password) < MIN_PASSWORD_LENGTH:
        problems.append(f"Use at least {MIN_PASSWORD_LENGTH} characters.")
    if len(password) > MAX_PASSWORD_LENGTH:
        problems.append(f"Use at most {MAX_PASSWORD_LENGTH} characters.")
    if is_common_password(password):
        problems.append("That password is on the list of the most common passwords.")
    if username and username.lower() in password.lower():
        problems.append("Do not include your username in your password.")
    return problems
