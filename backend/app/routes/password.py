"""
Password-security lab (Lab 03): strength analyzer, hashing demo and generator.

The submitted password is used only to compute the answer: it is never stored
or logged, and the activity log does not even record its length (input_length 0),
because a password's length is useful to an attacker.
"""

from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.labs import lab03_passwords as lab03
from app.schemas.password import (
    GenerateRequest,
    GenerateResponse,
    HashDemoResponse,
    PasswordAnalysis,
    PasswordRequest,
)
from app.security.deps import no_store
from app.services.activity import log_activity

router = APIRouter(prefix="/api/password", tags=["Password security (Lab 03)"], dependencies=[Depends(no_store)])

DB = Annotated[Session, Depends(get_db)]


def _log(db: Session, cipher: str, mode: str) -> None:
    log_activity(db, section="password", action="password-lab", cipher=cipher, mode=mode,
                 input_length=0, lab_number=3)


@router.post("/analyze", response_model=PasswordAnalysis)
def analyze(body: PasswordRequest, db: DB) -> dict:
    """Strength: entropy = length × log2(pool), common-list check, patterns, score 0–4, crack time."""
    result = lab03.analyze(body.password.get_secret_value())
    _log(db, "analyzer", "analyze")
    return result


@router.post("/hash-demo", response_model=HashDemoResponse)
def hash_demo(body: PasswordRequest, db: DB) -> dict:
    """Hash the password twice with MD5, SHA-256, salted SHA-256, bcrypt and Argon2id, with timings."""
    result = lab03.hash_demo(body.password.get_secret_value())
    _log(db, "hash-demo", "hash")
    return result


@router.post("/generate", response_model=GenerateResponse)
def generate(body: GenerateRequest, db: DB) -> dict:
    """Generate a random password or passphrase with Python's ``secrets`` module."""
    if body.mode == "passphrase":
        result = lab03.generate_passphrase(body.words, body.separator)
        detail = f"{result['words']} words from a list of {result['wordlist_size']}"
    else:
        result = lab03.generate_password(body.length, body.lowercase, body.uppercase, body.digits, body.symbols)
        detail = f"{result['length']} characters from an alphabet of {result['alphabet_size']}"
    _log(db, "generator", body.mode)
    return {"password": result["password"], "entropy_bits": result["entropy_bits"], "mode": body.mode, "detail": detail}
