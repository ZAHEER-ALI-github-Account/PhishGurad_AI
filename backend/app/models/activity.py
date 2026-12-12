"""
Activity log: one row per action performed in the app. The dashboard (Phase 9)
and reports (Phase 15) are built from it.

Rule R5: a row never holds plaintext, passwords, keys or file names — only
which tool was used, in which mode, and how long the input was. Rows are
written through ``app.services.activity.log_activity``, which enforces this.
"""

from datetime import datetime, timezone

from sqlalchemy import JSON, DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class ActivityLog(Base):
    """One logged action, e.g. section "crypto", action "classical", detail
    ``{"cipher": "caesar", "mode": "encrypt", "input_length": 11}``."""

    __tablename__ = "activity_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # Filled in once login exists (Phase 8); anonymous use leaves it empty.
    user_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    section: Mapped[str] = mapped_column(String(40), index=True)
    action: Mapped[str] = mapped_column(String(40))
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    lab_number: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now, index=True)
