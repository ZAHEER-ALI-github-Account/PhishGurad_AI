"""Tests for the live CIA Triad check (Lab 01)."""

import pytest
from sqlalchemy.exc import OperationalError

from app.database import Base, SessionLocal, engine
from app.labs import lab01_cia
from app.models import ActivityLog  # noqa: F401  (registers the tables)


@pytest.fixture(scope="module", autouse=True)
def tables():
    Base.metadata.create_all(bind=engine)


@pytest.fixture
def db():
    with SessionLocal() as session:
        yield session


# --- Each pillar passes ------------------------------------------------------

def test_confidentiality_passes():
    result = lab01_cia.check_confidentiality()
    assert result["pillar"] == "confidentiality" and result["ok"] is True
    assert [c["ok"] for c in result["checks"]] == [True, True, True]
    assert "AES-256-GCM" in result["detail"]


def test_integrity_passes():
    result = lab01_cia.check_integrity()
    assert result["pillar"] == "integrity" and result["ok"] is True
    assert all(c["ok"] for c in result["checks"])
    assert "SHA-256" in result["detail"]


def test_availability_passes(db):
    result = lab01_cia.check_availability(db)
    assert result["pillar"] == "availability" and result["ok"] is True
    assert 0 <= result["ms"] < lab01_cia.AVAILABILITY_LIMIT_MS


def test_run_cia_check_all_green(db):
    result = lab01_cia.run_cia_check(db)
    assert result["ok"] is True
    assert [p["pillar"] for p in result["pillars"]] == ["confidentiality", "integrity", "availability"]
    assert all(p["ok"] for p in result["pillars"])
    assert result["checked_at"].tzinfo is not None


def test_no_test_message_or_key_is_returned(db):
    text = str(lab01_cia.run_cia_check(db))
    assert "CIA confidentiality check" not in text      # the secret test message
    assert "Invoice 1024" not in text                   # the integrity record


# --- Each pillar fails when its guarantee is broken -----------------------------

def test_confidentiality_fails_if_decryption_is_wrong(monkeypatch):
    monkeypatch.setattr(lab01_cia.aes, "decrypt_text", lambda token, key=None, password=None: "something else")
    result = lab01_cia.check_confidentiality()
    assert result["ok"] is False
    assert {c["name"]: c["ok"] for c in result["checks"]}["The right key decrypts it"] is False


def test_integrity_fails_if_tampering_goes_unnoticed(monkeypatch):
    monkeypatch.setattr(lab01_cia.hashing, "compare", lambda a, b: True)    # a "hash check" that sees nothing
    result = lab01_cia.check_integrity()
    assert result["ok"] is False
    assert {c["name"]: c["ok"] for c in result["checks"]}["Flipping one bit is detected"] is False


class _BrokenSession:
    def execute(self, *args, **kwargs):
        raise OperationalError("SELECT 1", {}, Exception("database is down"))

    def rollback(self):
        pass


def test_availability_fails_when_database_is_down():
    result = lab01_cia.check_availability(_BrokenSession())
    assert result["ok"] is False
    assert "did not answer" in result["detail"]


def test_availability_fails_when_too_slow(db, monkeypatch):
    monkeypatch.setattr(lab01_cia, "AVAILABILITY_LIMIT_MS", 0)
    result = lab01_cia.check_availability(db)
    assert result["ok"] is False
    assert result["checks"][0]["ok"] is True          # it answered…
    assert result["checks"][1]["ok"] is False         # …but too slowly


def test_overall_result_fails_if_any_pillar_fails(db, monkeypatch):
    monkeypatch.setattr(lab01_cia.hashing, "compare", lambda a, b: True)
    result = lab01_cia.run_cia_check(db)
    assert result["ok"] is False
    assert [p["ok"] for p in result["pillars"]] == [True, False, True]
