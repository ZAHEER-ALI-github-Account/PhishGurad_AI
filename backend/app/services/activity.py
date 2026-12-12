"""
Writing to the activity log — the ONLY way rows are added to ``activity_logs``.

Rule R5: never store or log plaintext, passwords or private keys. This helper
makes that impossible by design: it has no free-text parameter at all. It
stores the cipher name, the mode and the input LENGTH — and every name must
be a short lowercase identifier such as "caesar" or "encrypt", so a message
or key can never slip in by mistake.
"""

import logging
import re

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.models.activity import ActivityLog

logger = logging.getLogger(__name__)

#: Short lowercase identifiers only: letters, digits, "_", "." and "-", max 40 characters.
_IDENTIFIER = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,39}$")


def log_activity(
    db: Session,
    *,
    section: str,
    action: str,
    cipher: str,
    mode: str,
    input_length: int,
    lab_number: int | None = None,
    user_id: int | None = None,
) -> ActivityLog | None:
    """Record one action. Stores only section, action, cipher, mode, input length,
    lab number, user id and time — ``detail`` is always exactly
    ``{"cipher", "mode", "input_length"}``.

    A database error is logged (without any user data) and swallowed, so a
    logging problem never breaks the tool the user is using.

    Raises:
        TypeError: if a name is not a short lowercase identifier or the length is
            not a non-negative whole number (a programming mistake, not user input).
    """
    for name, value in (("section", section), ("action", action), ("cipher", cipher), ("mode", mode)):
        if not isinstance(value, str) or not _IDENTIFIER.match(value):
            raise TypeError(f"log_activity: {name} must be a short lowercase identifier.")
    if isinstance(input_length, bool) or not isinstance(input_length, int) or input_length < 0:
        raise TypeError("log_activity: input_length must be a non-negative whole number.")

    entry = ActivityLog(
        user_id=user_id,
        section=section,
        action=action,
        lab_number=lab_number,
        detail={"cipher": cipher, "mode": mode, "input_length": input_length},
    )
    try:
        db.add(entry)
        db.commit()
    except SQLAlchemyError:
        db.rollback()
        logger.warning("Could not save an activity log entry (section=%s, action=%s).", section, action)
        return None
    return entry
