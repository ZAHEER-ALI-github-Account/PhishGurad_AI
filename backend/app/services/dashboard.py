"""
The Overview dashboard: every number is computed from the activity log.

The log only ever holds tool names, modes and input lengths (rule R5), so the
dashboard can show what has been done without exposing anything secret.

Security score (0–100) — a transparent sum of five parts:
    CIA Triad check        40  passed within 24 h = 40, passed earlier = 20, failed / never run = 0
    Key-vault encryption   15  PG_MASTER_KEY is a valid 32-byte key
    Account protection     15  Argon2id hashes, 5-try lockout, strong JWT secret (enforced at startup)
    No recent threats      15  minus 5 for each malicious / phishing scan result in the last 7 days
    Lab coverage           15  share of the 13 labs used at least once
"""

from datetime import date, datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.crypto.modern import hashing
from app.labs.catalog import LABS
from app.models.activity import ActivityLog
from app.services.crypto_catalog import cipher_list

#: Sections the scanners (Phases 11–12) log their results under.
SCAN_SECTIONS = ("scanner",)
#: Scan result modes that count as a threat found.
THREAT_MODES = ("malicious", "suspicious", "phishing")
CIA_FRESH_HOURS = 24
RECENT_ITEMS = 10
DAYS = 7

_AUTH_LABELS = {
    "register": "Account created",
    "success": "Signed in",
    "failure": "Failed sign-in",
    "locked": "Sign-in blocked by lockout",
}
_EXTRA_NAMES = {
    "frequency": "Frequency analysis", "signature": "Signature", "analyzer": "Password analyzer",
    "hash-demo": "Password hashing demo", "generator": "Password generator", "argon2id": "Argon2id",
}


def utc_now() -> datetime:
    """The current time in UTC (tests may replace it)."""
    return datetime.now(timezone.utc)


def _as_utc(moment: datetime) -> datetime:
    # SQLite gives stored datetimes back without a timezone; they are always UTC.
    return moment.astimezone(timezone.utc) if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _names() -> dict[str, str]:
    names = {item["id"]: item["name"] for item in cipher_list()}
    names.update({name: info["name"] for name, info in hashing.ALGORITHMS.items()})
    names.update(_EXTRA_NAMES)
    return names


def describe(row: ActivityLog, names: dict[str, str]) -> str:
    """A short human label for one activity row, e.g. "Caesar · encrypt" or "Signed in"."""
    cipher = row.detail.get("cipher", "")
    mode = row.detail.get("mode", "")
    if row.section == "auth":
        return _AUTH_LABELS.get(mode, mode)
    if row.section == "dashboard":
        return "CIA check passed" if mode == "pass" else "CIA check failed"
    return f"{names.get(cipher, cipher)} · {mode.replace('-', ' ')}"


def _threat_count(db: Session, since: datetime | None = None) -> int:
    query = select(func.count()).select_from(ActivityLog).where(
        ActivityLog.section.in_(SCAN_SECTIONS),
        ActivityLog.detail["mode"].as_string().in_(THREAT_MODES),
    )
    if since is not None:
        query = query.where(ActivityLog.created_at >= since)
    return db.scalar(query) or 0


def _last_cia_check(db: Session) -> dict | None:
    row = db.scalars(
        select(ActivityLog)
        .where(ActivityLog.section == "dashboard", ActivityLog.action == "cia-check")
        .order_by(ActivityLog.id.desc())
        .limit(1)
    ).first()
    if row is None:
        return None
    return {"ok": row.detail.get("mode") == "pass", "checked_at": _as_utc(row.created_at)}


def _activity_by_day(db: Session, today: date) -> list[dict]:
    first_day = today - timedelta(days=DAYS - 1)
    since = datetime.combine(first_day, datetime.min.time(), tzinfo=timezone.utc)
    counts = {first_day + timedelta(days=i): 0 for i in range(DAYS)}
    for created in db.scalars(select(ActivityLog.created_at).where(ActivityLog.created_at >= since)):
        day = _as_utc(created).date()
        if day in counts:
            counts[day] += 1
    return [{"date": day.isoformat(), "count": count} for day, count in counts.items()]


def _score(cia: dict | None, now: datetime, threats_7d: int, labs_used: int) -> list[dict]:
    if cia is None:
        cia_points, cia_detail = 0, "The CIA Triad check has not been run yet."
    elif not cia["ok"]:
        cia_points, cia_detail = 0, "The last CIA Triad check FAILED."
    elif now - cia["checked_at"] <= timedelta(hours=CIA_FRESH_HOURS):
        cia_points, cia_detail = 40, "The CIA Triad check passed in the last 24 hours."
    else:
        cia_points, cia_detail = 20, "The CIA Triad check passed, but more than 24 hours ago — run it again."

    vault_ok = settings.master_key_bytes is not None
    threat_points = max(0, 15 - 5 * threats_7d)
    return [
        {"label": "CIA Triad check", "points": cia_points, "max": 40, "detail": cia_detail},
        {"label": "Key-vault encryption", "points": 15 if vault_ok else 0, "max": 15,
         "detail": "PG_MASTER_KEY is set: saved private keys are encrypted." if vault_ok
         else "PG_MASTER_KEY is missing: the key vault cannot store private keys."},
        {"label": "Account protection", "points": 15, "max": 15,
         "detail": "Argon2id password hashes, 5-try temporary lockout and a strong JWT secret are active."},
        {"label": "No recent threats", "points": threat_points, "max": 15,
         "detail": "No threats found by scans in the last 7 days." if threats_7d == 0
         else f"{threats_7d} threat(s) found by scans in the last 7 days."},
        {"label": "Lab coverage", "points": round(15 * labs_used / len(LABS)), "max": 15,
         "detail": f"{labs_used} of {len(LABS)} labs used at least once."},
    ]


def build_overview(db: Session) -> dict:
    """Everything the Overview page shows, in one response."""
    now = utc_now()
    by_section = dict(db.execute(select(ActivityLog.section, func.count()).group_by(ActivityLog.section)).all())
    by_lab = dict(db.execute(
        select(ActivityLog.lab_number, func.count())
        .where(ActivityLog.lab_number.is_not(None))
        .group_by(ActivityLog.lab_number)
    ).all())

    week_ago = now - timedelta(days=DAYS)
    threats_7d = _threat_count(db, since=week_ago)
    cia = _last_cia_check(db)
    labs = [{"number": lab["number"], "title": lab["title"], "section": lab["section"],
             "count": by_lab.get(lab["number"], 0)} for lab in LABS]
    labs_used = sum(1 for lab in labs if lab["count"] > 0)

    names = _names()
    recent_rows = db.scalars(select(ActivityLog).order_by(ActivityLog.id.desc()).limit(RECENT_ITEMS)).all()
    parts = _score(cia, now, threats_7d, labs_used)

    return {
        "tiles": [
            {"key": "scans", "label": "Scans", "value": sum(by_section.get(s, 0) for s in SCAN_SECTIONS),
             "hint": "Files, URLs and emails checked by the scanners (Phases 11–12)."},
            {"key": "crypto_ops", "label": "Crypto operations", "value": by_section.get("crypto", 0),
             "hint": "Encrypt, decrypt, hash, sign and verify in the Cryptography Center."},
            {"key": "threats", "label": "Threats found", "value": _threat_count(db),
             "hint": "Malicious, suspicious or phishing results from the scanners."},
            {"key": "risks", "label": "Open risks", "value": None,
             "hint": "The risk register arrives in Phase 14."},
        ],
        "score": sum(part["points"] for part in parts),
        "score_parts": parts,
        "activity_7d": _activity_by_day(db, now.date()),
        "recent": [{"at": _as_utc(row.created_at), "section": row.section, "label": describe(row, names),
                    "lab_number": row.lab_number} for row in recent_rows],
        "cia": cia,
        "labs": labs,
        "labs_used": labs_used,
    }
