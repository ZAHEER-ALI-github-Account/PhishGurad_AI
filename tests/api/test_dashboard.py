"""Tests for the Overview dashboard routes (Lab 01)."""

from datetime import date, datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.config import settings
from app.database import SessionLocal
from app.main import app
from app.models import ActivityLog
from app.services import dashboard

API = "/api/dashboard"


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as test_client:
        yield test_client


def overview(client) -> dict:
    response = client.get(f"{API}/overview")
    assert response.status_code == 200
    return response.json()


def test_cia_check_shows_three_green_pillars(client):
    response = client.post(f"{API}/cia-check")
    assert response.status_code == 200
    body = response.json()
    assert body["ok"] is True
    assert [(p["title"], p["ok"]) for p in body["pillars"]] == [
        ("Confidentiality", True), ("Integrity", True), ("Availability", True),
    ]
    for pillar in body["pillars"]:
        assert pillar["checks"] and all(check["ok"] for check in pillar["checks"])


def test_cia_check_is_logged_for_lab_01(client):
    client.post(f"{API}/cia-check")
    with SessionLocal() as db:
        row = db.query(ActivityLog).filter_by(section="dashboard").order_by(ActivityLog.id.desc()).first()
    assert row.action == "cia-check" and row.lab_number == 1
    assert row.detail == {"cipher": "cia", "mode": "pass", "input_length": 0}


def test_overview_shape(client):
    body = overview(client)
    assert [tile["key"] for tile in body["tiles"]] == ["scans", "crypto_ops", "threats", "risks"]
    assert 0 <= body["score"] <= 100
    assert sum(part["points"] for part in body["score_parts"]) == body["score"]
    assert sum(part["max"] for part in body["score_parts"]) == 100
    days = [date.fromisoformat(day["date"]) for day in body["activity_7d"]]
    assert len(days) == 7
    assert days[-1] == datetime.now(timezone.utc).date()                  # days are UTC days
    assert all(later - earlier == timedelta(days=1) for earlier, later in zip(days, days[1:]))
    assert len(body["labs"]) == 13
    assert [lab["number"] for lab in body["labs"]] == list(range(1, 14))


def test_risks_tile_is_empty_until_phase_14(client):
    risks = {tile["key"]: tile for tile in overview(client)["tiles"]}["risks"]
    assert risks["value"] is None and "Phase 14" in risks["hint"]


def test_counts_follow_real_activity(client):
    before = overview(client)
    crypto_before = {t["key"]: t["value"] for t in before["tiles"]}["crypto_ops"]
    today_before = before["activity_7d"][-1]["count"]

    client.post("/api/crypto/classical/caesar/encrypt", json={"text": "HELLO", "shift": 3})
    client.post("/api/crypto/hash", json={"text": "Hello"})

    after = overview(client)
    assert {t["key"]: t["value"] for t in after["tiles"]}["crypto_ops"] == crypto_before + 2
    assert after["activity_7d"][-1]["count"] == today_before + 2
    assert after["recent"][0]["label"] == "SHA-256 · hash"
    assert after["recent"][1]["label"] == "Caesar · encrypt"


def test_lab_coverage_marks_used_labs(client):
    client.post("/api/crypto/classical/playfair/encrypt", json={"text": "HELLO", "key": "KEY"})
    client.post(f"{API}/cia-check")
    labs = {lab["number"]: lab for lab in overview(client)["labs"]}
    assert labs[6]["count"] >= 1 and labs[1]["count"] >= 1
    assert labs[6]["title"] == "Playfair Cipher"
    assert overview(client)["labs_used"] >= 2


def test_score_rewards_a_fresh_passing_cia_check(client):
    client.post(f"{API}/cia-check")
    body = overview(client)
    assert body["cia"]["ok"] is True
    cia_part = next(p for p in body["score_parts"] if p["label"] == "CIA Triad check")
    assert cia_part["points"] == 40


def test_stale_cia_check_earns_fewer_points(client, monkeypatch):
    client.post(f"{API}/cia-check")
    real_now = dashboard.utc_now()
    monkeypatch.setattr(dashboard, "utc_now", lambda: real_now + timedelta(hours=25))
    cia_part = next(p for p in overview(client)["score_parts"] if p["label"] == "CIA Triad check")
    assert cia_part["points"] == 20 and "more than 24 hours" in cia_part["detail"]


def test_missing_master_key_lowers_the_score(client, monkeypatch):
    with_key = overview(client)["score"]
    monkeypatch.setattr(settings, "master_key", SecretStr("change-me-base64-32-bytes"))
    vault = next(p for p in overview(client)["score_parts"] if p["label"] == "Key-vault encryption")
    assert vault["points"] == 0
    assert overview(client)["score"] == with_key - 15


def test_threats_reduce_the_score(client):
    from app.services.activity import log_activity

    with SessionLocal() as db:
        log_activity(db, section="scanner", action="file", cipher="sha256", mode="malicious", input_length=0, lab_number=9)
    body = overview(client)
    tiles = {t["key"]: t["value"] for t in body["tiles"]}
    assert tiles["threats"] >= 1 and tiles["scans"] >= 1
    threat_part = next(p for p in body["score_parts"] if p["label"] == "No recent threats")
    assert threat_part["points"] <= 10


def test_recent_activity_has_no_secrets_or_user_ids(client):
    client.post("/api/crypto/aes/encrypt", json={"text": "DASHBOARD-SECRET-MARKER", "password": "PW-MARKER-77"})
    body = overview(client)
    text = str(body)
    assert "DASHBOARD-SECRET-MARKER" not in text and "PW-MARKER-77" not in text
    for item in body["recent"]:
        assert set(item) == {"at", "section", "label", "lab_number"}
