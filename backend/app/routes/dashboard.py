"""Overview dashboard and the live CIA Triad check (Lab 01)."""

from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.labs import lab01_cia
from app.schemas.dashboard import CiaResult, Overview
from app.services.activity import log_activity
from app.services.dashboard import build_overview

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard (Lab 01)"])

DB = Annotated[Session, Depends(get_db)]


@router.post("/cia-check", response_model=CiaResult)
def cia_check(db: DB) -> dict:
    """Check Confidentiality (AES-256-GCM), Integrity (SHA-256 tamper test) and Availability (DB latency)."""
    result = lab01_cia.run_cia_check(db)
    log_activity(db, section="dashboard", action="cia-check", cipher="cia",
                 mode="pass" if result["ok"] else "fail", input_length=0, lab_number=1)
    return result


@router.get("/overview", response_model=Overview)
def overview(db: DB) -> dict:
    """Stat tiles, security score, 7-day activity, recent activity, CIA status and lab coverage."""
    return build_overview(db)
