"""FastAPI dependencies shared by the routes: the signed-in user and no-cache headers."""

from typing import Annotated

from fastapi import Depends, HTTPException, Response
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.user import User
from app.security.tokens import TokenError, decode_access_token

#: Reads "Authorization: Bearer <token>". tokenUrl makes the Authorize button in /docs work.
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login", auto_error=False)

NOT_SIGNED_IN = "Not signed in, or your session has expired. Please sign in again."


def no_store(response: Response) -> None:
    """Tell browsers and proxies not to keep copies of responses with secrets (keys, passwords)."""
    response.headers["Cache-Control"] = "no-store"


def get_current_user(
    token: Annotated[str | None, Depends(oauth2_scheme)],
    db: Annotated[Session, Depends(get_db)],
) -> User:
    """Return the signed-in user, or answer 401.

    Every failure — no token, bad signature, wrong algorithm, expired, unknown
    user — gives the same message, so the response does not help an attacker.
    """
    unauthorized = HTTPException(status_code=401, detail=NOT_SIGNED_IN, headers={"WWW-Authenticate": "Bearer"})
    if not token:
        raise unauthorized
    try:
        payload = decode_access_token(token)
        user_id = int(payload["sub"])
    except (TokenError, KeyError, ValueError):
        raise unauthorized from None
    user = db.get(User, user_id)
    if user is None:
        raise unauthorized
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]
