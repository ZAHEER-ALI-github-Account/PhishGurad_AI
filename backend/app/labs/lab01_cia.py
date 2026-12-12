"""
Lab 01 — Introduction to Information Security: the CIA Triad, checked live.

Information security protects three things:

* Confidentiality — only authorised people can read the data.
  Check: encrypt a test message with AES-256-GCM under a fresh random key. The
  ciphertext must not contain the message, the right key must decrypt it, and
  a different key must be refused.
* Integrity — data cannot be changed without anyone noticing.
  Check: SHA-256 a test record twice (same digest), then flip ONE bit and
  confirm the digest no longer matches (constant-time comparison).
* Availability — the system works when people need it.
  Check: run a query against the database and time it.

Every check uses the real crypto engine (app.crypto) — the same code the
Cryptography Center runs. No test message or key is kept or returned.
"""

import base64
import secrets
import time
from datetime import datetime, timezone

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.crypto.modern import aes, hashing

#: A database answer slower than this counts as "not available enough".
AVAILABILITY_LIMIT_MS = 500


def _elapsed_ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000, 2)


def _pillar(pillar: str, title: str, checks: list[dict], ms: float, detail: str) -> dict:
    """Common result shape: the pillar passes only if every one of its checks passes."""
    return {"pillar": pillar, "title": title, "ok": all(c["ok"] for c in checks), "ms": ms,
            "checks": checks, "detail": detail}


def check_confidentiality() -> dict:
    """AES-256-GCM round trip with a fresh random key (never stored or returned)."""
    start = time.perf_counter()
    message = f"CIA confidentiality check {secrets.token_hex(8)}"
    key = aes.generate_key()
    token = aes.encrypt_text(message, key=key)
    ciphertext = base64.b64decode(token)

    try:
        recovered = aes.decrypt_text(token, key=key)
    except aes.DecryptionError:
        recovered = None
    try:
        aes.decrypt_text(token, key=aes.generate_key())
        wrong_key_refused = False
    except aes.DecryptionError:
        wrong_key_refused = True

    checks = [
        {"name": "The ciphertext does not reveal the message", "ok": message.encode() not in ciphertext},
        {"name": "The right key decrypts it", "ok": recovered == message},
        {"name": "A different key is refused", "ok": wrong_key_refused},
    ]
    return _pillar("confidentiality", "Confidentiality", checks, _elapsed_ms(start),
                   f"AES-256-GCM: {len(message)}-character message → {len(ciphertext)}-byte token, decrypted only with its key.")


def check_integrity() -> dict:
    """SHA-256 the same record twice, then with one bit flipped."""
    start = time.perf_counter()
    record = b"Invoice 1024: pay 5,000 PKR to account 12-3456. Nonce: " + secrets.token_bytes(8)
    digest = hashing.hash_bytes(record, "sha256")["hash"]
    digest_again = hashing.hash_bytes(record, "sha256")["hash"]

    tampered = bytearray(record)
    tampered[20] ^= 0x01            # flip a single bit of the amount
    tampered_digest = hashing.hash_bytes(bytes(tampered), "sha256")["hash"]

    checks = [
        {"name": "The same data gives the same SHA-256 digest", "ok": hashing.compare(digest, digest_again)},
        {"name": "Flipping one bit is detected", "ok": not hashing.compare(digest, tampered_digest)},
    ]
    return _pillar("integrity", "Integrity", checks, _elapsed_ms(start),
                   f"SHA-256 {digest[:12]}… vs one-bit-tampered {tampered_digest[:12]}…")


def check_availability(db: Session) -> dict:
    """Query the database and time the round trip."""
    start = time.perf_counter()
    try:
        reachable = db.execute(text("SELECT 1")).scalar_one() == 1
    except SQLAlchemyError:
        db.rollback()
        reachable = False
    latency = _elapsed_ms(start)
    checks = [
        {"name": "The database answers", "ok": reachable},
        {"name": f"It answers in under {AVAILABILITY_LIMIT_MS} ms", "ok": reachable and latency < AVAILABILITY_LIMIT_MS},
    ]
    detail = f"Database round trip: {latency} ms." if reachable else "The database did not answer."
    return _pillar("availability", "Availability", checks, latency, detail)


def run_cia_check(db: Session) -> dict:
    """Run all three checks. Returns ``{"ok", "pillars", "checked_at"}``."""
    pillars = [check_confidentiality(), check_integrity(), check_availability(db)]
    return {
        "ok": all(p["ok"] for p in pillars),
        "pillars": pillars,
        "checked_at": datetime.now(timezone.utc),
    }
