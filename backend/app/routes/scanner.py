"""
Threat scanner: the malware file scanner (Lab 09).

Uploaded files (up to 20 MB — the only route above the 10 MB default) are read
into memory, scanned as bytes and discarded: never saved, never executed. Only
the SHA-256 and the verdict are recorded, in the ``scans`` table; the activity
log gets the verdict alone. The URL and e-mail scanners join this router in Phase 12.
"""

import logging
from typing import Annotated

from fastapi import APIRouter, Depends, File, UploadFile
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.labs import lab09_malware
from app.models.scan import Scan
from app.schemas.scanner import FileScanResult
from app.security.deps import no_store
from app.security.limits import read_upload
from app.services.activity import log_activity

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/scanner", dependencies=[Depends(no_store)])

DB = Annotated[Session, Depends(get_db)]
TAG_FILE = "Threat scanner: files (Lab 09)"


def _record(db: Session, sha256: str, verdict: str) -> None:
    """Save the hash and verdict — nothing else about the file (R5)."""
    try:
        db.add(Scan(sha256=sha256, verdict=verdict))
        db.commit()
    except SQLAlchemyError:
        db.rollback()
        logger.warning("Could not save a scan record.")
    log_activity(db, section="scanner", action="file", cipher="file-scan", mode=verdict.lower(),
                 input_length=0, lab_number=9)


@router.post("/file", response_model=FileScanResult, tags=[TAG_FILE])
def scan_file(
    db: DB,
    file: Annotated[UploadFile, File(description="Any file up to 20 MB. It is scanned in memory, never run or saved.")],
) -> dict:
    """Scan a file: hashes, known-bad hash list, EICAR signature, risky / double extension,
    right-to-left override trick, disguised program and entropy → Clean / Suspicious / Malicious."""
    data = read_upload(file, settings.scanner_max_upload_bytes)
    result = lab09_malware.scan(data, file.filename)
    _record(db, result["sha256"], result["verdict"])
    return result
