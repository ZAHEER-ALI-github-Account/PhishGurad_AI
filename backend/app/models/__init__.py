"""
Database models (one class = one table).

Importing this package registers every table on ``Base.metadata`` so that
``create_all`` at startup creates them.
"""

from app.models.activity import ActivityLog
from app.models.key import StoredKey
from app.models.scan import Scan
from app.models.user import LoginAttempt, User

__all__ = ["ActivityLog", "LoginAttempt", "Scan", "StoredKey", "User"]
