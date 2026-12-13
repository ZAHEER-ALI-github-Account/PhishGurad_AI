"""
Digital Security: threat library and vulnerability checklist (Lab 02) and
PNG steganography (Lab 12).

The hidden message and its password are never logged or stored; uploaded
images are processed in memory only (10 MB / 10 megapixel limits).
"""

from pathlib import PurePath
from typing import Annotated

from fastapi import APIRouter, Depends, Form, Query, Response
from sqlalchemy.orm import Session

from app.database import get_db
from app.labs import lab02_threats, lab12_stego
from app.schemas.digital import (
    ChecklistQuestion,
    ChecklistRequest,
    ChecklistResult,
    StegoHideResult,
    StegoInfo,
    StegoRevealResult,
    Threat,
)
from app.security.deps import no_store
from app.security.uploads import ToolFile, stream_bytes
from app.services.activity import log_activity

router = APIRouter(dependencies=[Depends(no_store)])

DB = Annotated[Session, Depends(get_db)]
PngFile = ToolFile  # a PNG image, up to 10 MB and 10 megapixels
OptionalPassword = Annotated[str | None, Form(max_length=1024)]

TAG_THREATS = "Threats & vulnerabilities (Lab 02)"
TAG_STEGO = "Steganography (Lab 12)"


# --- Lab 02 ------------------------------------------------------------------

@router.get("/api/threats", response_model=list[Threat], tags=[TAG_THREATS])
def list_threats(category: Annotated[str | None, Query(max_length=40)] = None) -> list[dict]:
    """The threat library: description, real example, prevention and related lab for each threat."""
    items = lab02_threats.threats()
    if category:
        items = [t for t in items if t["category"].lower() == category.strip().lower()]
    return list(items)


@router.get("/api/threats/checklist", response_model=list[ChecklistQuestion], tags=[TAG_THREATS])
def checklist_questions() -> list[dict]:
    """The 15 yes/no questions of the vulnerability checklist ("yes" is always the secure answer)."""
    return lab02_threats.checklist_questions()


@router.post("/api/threats/checklist", response_model=ChecklistResult, tags=[TAG_THREATS])
def score_checklist(body: ChecklistRequest, db: DB) -> dict:
    """Score the answers: weighted score 0–100, Low / Medium / High risk, and advice for every "no"."""
    result = lab02_threats.score_checklist(body.answers)
    log_activity(db, section="threats", action="checklist", cipher="checklist",
                 mode=result["risk_level"].lower(), input_length=0, lab_number=2)
    return result


# --- Lab 12 ------------------------------------------------------------------

def _stego_name(filename: str | None) -> str:
    stem = PurePath((filename or "image").replace("\\", "/")).stem
    safe = "".join(ch for ch in stem if ch.isalnum() or ch in "-_.")[:100] or "image"
    return f"{safe}-stego.png"


@router.post("/api/stego/capacity", response_model=StegoInfo, tags=[TAG_STEGO])
def stego_capacity(file: PngFile) -> dict:
    """How many bytes a PNG can hide: width × height × 3 / 8 − 4."""
    return lab12_stego.image_info(file.data)


@router.post("/api/stego/hide", response_model=StegoHideResult, tags=[TAG_STEGO])
def stego_hide(
    db: DB,
    file: PngFile,
    message: Annotated[str, Form(min_length=1, max_length=lab12_stego.MAX_MESSAGE_CHARS)],
    password: OptionalPassword = None,
) -> Response:
    """Hide a message in the image's least significant bits; with a password it is encrypted first."""
    result = lab12_stego.hide(file.data, message, password or None)
    log_activity(db, section="stego", action="stego", cipher="lsb", mode="hide-encrypted" if result["encrypted"] else "hide",
                 input_length=len(message), lab_number=12)
    # Two PNGs as base64 can pass 4.5 MB, so the JSON is streamed (see uploads.stream_bytes).
    body = StegoHideResult(
        filename=_stego_name(file.filename),
        image_png_base64=lab12_stego.to_base64(result["png"]),
        diff_png_base64=lab12_stego.to_base64(result["diff_png"]),
        capacity_bytes=result["capacity_bytes"],
        payload_bytes=result["payload_bytes"],
        bits_changed=result["bits_changed"],
        encrypted=result["encrypted"],
    )
    return stream_bytes(body.model_dump_json().encode("utf-8"), "application/json")


@router.post("/api/stego/reveal", response_model=StegoRevealResult, tags=[TAG_STEGO])
def stego_reveal(db: DB, file: PngFile, password: OptionalPassword = None) -> dict:
    """Read a hidden message. Images without one give "No hidden message found" (HTTP 400)."""
    result = lab12_stego.reveal(file.data, password or None)
    log_activity(db, section="stego", action="stego", cipher="lsb", mode="reveal", input_length=0, lab_number=12)
    return result
