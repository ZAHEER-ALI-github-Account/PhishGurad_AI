"""
Malware scanner history (Lab 09): one row per scanned file.

Rule R5: a row holds only the file's SHA-256 and the verdict — never the file's
contents, its name or its size. Uploaded files are scanned in memory and
discarded as soon as the response is sent.
"""

from datetime import datetime, timezone

from sqlalchemy import DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Scan(Base):
    """One scan result, e.g. sha256 ``"275a02…"``, verdict ``"Malicious"``."""

    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    verdict: Mapped[str] = mapped_column(String(12))              # Clean | Suspicious | Malicious
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now, index=True)
