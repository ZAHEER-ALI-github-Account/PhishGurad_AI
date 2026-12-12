"""
Key vault: key pairs a signed-in user chose to save.

The private key is NEVER stored as plaintext: ``private_key_encrypted`` holds
AES-256-GCM ciphertext made with ``PG_MASTER_KEY`` and bound to the owner
(see ``app.security.vault``). Public keys are public, so they are stored as-is.
"""

from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class StoredKey(Base):
    """One saved key pair (or public key only)."""

    __tablename__ = "stored_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(60))
    algorithm: Mapped[str] = mapped_column(String(20))            # e.g. "rsa-2048", "ed25519"
    fingerprint: Mapped[str] = mapped_column(String(64))          # SHA-256 of the public key (DER), hex
    public_pem: Mapped[str] = mapped_column(Text)
    private_key_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now)
