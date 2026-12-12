"""System routes: API root, health check and the lab catalog."""

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.config import APP_VERSION
from app.database import get_db
from app.labs.catalog import LABS, get_lab

router = APIRouter(tags=["system"])


class LabInfo(BaseModel):
    """One lab from the SMIU lab manual and the feature that implements it."""

    number: int
    title: str
    objectives: list[str]
    feature: str
    section: str
    phase: list[int]


@router.get("/")
def root() -> dict:
    """Confirm the API is running."""
    return {"message": "PhishGuard AI API running"}


@router.get("/api/health")
def health(db: Session = Depends(get_db)):
    """Report API and database status. Returns 503 if the database is unreachable."""
    try:
        db.execute(text("SELECT 1"))
        database = "ok"
    except SQLAlchemyError:
        database = "error"

    body = {
        "status": "ok" if database == "ok" else "degraded",
        "api": "ok",
        "database": database,
        "version": APP_VERSION,
    }
    return body if database == "ok" else JSONResponse(body, status_code=503)


@router.get("/api/labs", response_model=list[LabInfo])
def list_labs() -> list[dict]:
    """List all 13 labs with their objectives and PhishGuard AI feature."""
    return LABS


@router.get("/api/labs/{number}", response_model=LabInfo)
def lab_detail(number: int) -> dict:
    """Get one lab by number (1–13)."""
    lab = get_lab(number)
    if lab is None:
        raise HTTPException(status_code=404, detail="Lab not found. Labs are numbered 1 to 13.")
    return lab
