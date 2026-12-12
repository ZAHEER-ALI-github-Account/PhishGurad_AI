"""
Login tokens: JSON Web Tokens (JWT) signed with HMAC-SHA256 (HS256).

A JWT is three Base64URL parts joined by dots: header.payload.signature.
The signature is HMAC-SHA256(header.payload, PG_SECRET_KEY), so anyone can
READ the payload but only the server, which knows the secret, can CREATE a
valid one. Changing a single character of the payload breaks the signature.

Security rules applied here:
* The secret comes only from PG_SECRET_KEY in backend/.env (never from code);
  the app refuses to start if it is missing or weak (see app.config.check_settings).
* Only HS256 is accepted. A token whose header says ``"alg": "none"`` (no
  signature at all) or any other algorithm is rejected before anything else
  is looked at — this blocks the classic "alg none" and algorithm-confusion attacks.
* Tokens expire after 30 minutes; ``exp``, ``iat`` and ``sub`` are required.
"""

import secrets
from datetime import datetime, timedelta, timezone

import jwt

from app.config import settings

ALGORITHM = "HS256"
ACCESS_TOKEN_MINUTES = 30


class TokenError(Exception):
    """The token is missing, malformed, expired, forged or uses a forbidden algorithm."""


def _secret() -> str:
    return settings.secret_key.get_secret_value()


def create_access_token(user_id: int, now: datetime | None = None) -> str:
    """Create a signed access token for a user, valid for 30 minutes."""
    issued = now or datetime.now(timezone.utc)
    payload = {
        "sub": str(user_id),
        "type": "access",
        "iat": issued,
        "exp": issued + timedelta(minutes=ACCESS_TOKEN_MINUTES),
        "jti": secrets.token_hex(8),   # unique token id
    }
    return jwt.encode(payload, _secret(), algorithm=ALGORITHM)


def decode_access_token(token: str) -> dict:
    """Verify a token and return its payload.

    Raises:
        TokenError: for any problem — a malformed token, an algorithm other than
            HS256 (including "none"), a bad signature, or an expired token.
    """
    try:
        header = jwt.get_unverified_header(token)
    except jwt.InvalidTokenError:
        raise TokenError("Malformed token.") from None

    # Check the algorithm FIRST: never let the token choose how it is verified.
    if header.get("alg") != ALGORITHM:
        raise TokenError("Token algorithm not allowed.")

    try:
        payload = jwt.decode(
            token,
            _secret(),
            algorithms=[ALGORITHM],                      # the only algorithm PyJWT may use
            options={"require": ["exp", "iat", "sub"]},
        )
    except jwt.ExpiredSignatureError:
        raise TokenError("Token expired.") from None
    except jwt.InvalidTokenError:
        raise TokenError("Invalid token.") from None

    if payload.get("type") != "access":
        raise TokenError("Wrong token type.")
    return payload
