"""
Accounts and sign-in (Lab 03): register, log in for a 30-minute JWT, and "who am I".

* Passwords are stored only as Argon2id hashes (app.security.passwords).
* Wrong username and wrong password give the SAME 401 message.
* 5 consecutive failures lock the username for 5 minutes (temporary) → 429.
"""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.auth import RegisterRequest, TokenResponse, UserOut
from app.security.deps import CurrentUser, no_store
from app.security.tokens import ACCESS_TOKEN_MINUTES, create_access_token
from app.services.activity import log_activity
from app.services.auth import (
    GENERIC_LOGIN_ERROR,
    LOCKED_ERROR,
    AccountLocked,
    LoginFailed,
    UsernameTaken,
    authenticate,
    register_user,
)

router = APIRouter(prefix="/api/auth", tags=["Auth (Lab 03)"], dependencies=[Depends(no_store)])

DB = Annotated[Session, Depends(get_db)]


def _log(db: Session, mode: str, user_id: int | None = None) -> None:
    """Audit sign-in events: what happened and to which account id — never a username or password."""
    log_activity(db, section="auth", action="login" if mode != "register" else "register",
                 cipher="argon2id", mode=mode, input_length=0, lab_number=3, user_id=user_id)


@router.post("/register", response_model=UserOut, status_code=201)
def register(body: RegisterRequest, db: DB):
    """Create an account. The password must be 10+ characters and not a common password."""
    try:
        user = register_user(db, body.username, body.password.get_secret_value())
    except UsernameTaken:
        raise HTTPException(status_code=409, detail="That username is already taken.") from None
    _log(db, "register", user.id)
    return user


@router.post("/login", response_model=TokenResponse)
def login(form: Annotated[OAuth2PasswordRequestForm, Depends()], db: DB) -> dict:
    """Sign in with form fields ``username`` and ``password``; returns a 30-minute bearer token."""
    try:
        user = authenticate(db, form.username, form.password)
    except AccountLocked as exc:
        _log(db, "locked")
        raise HTTPException(status_code=429, detail=LOCKED_ERROR,
                            headers={"Retry-After": str(exc.retry_after)}) from None
    except LoginFailed:
        _log(db, "failure")
        raise HTTPException(status_code=401, detail=GENERIC_LOGIN_ERROR,
                            headers={"WWW-Authenticate": "Bearer"}) from None
    _log(db, "success", user.id)
    return {
        "access_token": create_access_token(user.id),
        "token_type": "bearer",
        "expires_in": ACCESS_TOKEN_MINUTES * 60,
        "username": user.username,
    }


@router.get("/me", response_model=UserOut)
def me(user: CurrentUser):
    """The signed-in user (requires ``Authorization: Bearer <token>``)."""
    return user
