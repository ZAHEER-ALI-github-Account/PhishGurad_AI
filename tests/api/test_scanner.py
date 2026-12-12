"""Tests for the malware file scanner route (Lab 09) and its 20 MB upload limit.

The EICAR test string only ever exists in memory here: it comes from
``lab09_malware.eicar_bytes()``, never from a file on disk.
"""

import tempfile

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import inspect, select
from starlette.formparsers import MultiPartParser

from app.config import settings
from app.database import SessionLocal, engine
from app.labs import lab09_malware
from app.main import app
from app.models import ActivityLog, Scan

URL = "/api/scanner/file"
MB = 1024 * 1024
DEMO_SAMPLE = b"PhishGuard AI harmless known-bad sample for the Lab 09 hash check\n"


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as test_client:
        yield test_client


def scan(client, data: bytes, name: str = "file.bin"):
    return client.post(URL, files={"file": (name, data, "application/octet-stream")})


def db_dump() -> str:
    raw = engine.raw_connection()
    try:
        return "\n".join(raw.driver_connection.iterdump())
    finally:
        raw.close()


# --- verdicts ------------------------------------------------------------------------

def test_eicar_upload_is_malicious(client):
    response = scan(client, lab09_malware.eicar_bytes(), "eicar.com")
    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "Malicious"
    assert {r["id"] for r in body["reasons"]} >= {"hash", "signature"}
    assert body["sha256"] == "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    assert response.headers["cache-control"] == "no-store"


def test_double_extension_upload_is_suspicious(client):
    body = scan(client, b"%PDF-1.7", "invoice.pdf.exe").json()
    assert body["verdict"] == "Suspicious"
    assert "double_extension" in {r["id"] for r in body["reasons"]}


def test_plain_text_upload_is_clean(client):
    body = scan(client, b"Shopping list: milk, bread, eggs.\n", "list.txt").json()
    assert body["verdict"] == "Clean" and body["reasons"] == []
    assert len(body["checks"]) == 7


def test_listed_hash_upload_is_malicious(client):
    body = scan(client, DEMO_SAMPLE, "sample.txt").json()
    assert body["verdict"] == "Malicious"
    assert [r["id"] for r in body["reasons"]] == ["hash"]


def test_rtl_override_in_uploaded_name(client):
    body = scan(client, b"x", "invoice\u202efdp.exe").json()
    assert body["verdict"] == "Suspicious"
    assert body["apparent_name"] == "invoiceexe.pdf"
    assert body["file_name"] == "invoice[U+202E]fdp.exe"


def test_missing_file_is_a_friendly_422(client):
    response = client.post(URL)
    assert response.status_code == 422
    assert "file" in response.text.lower()


# --- privacy: only the hash and verdict are recorded ------------------------------------

def test_scans_table_has_only_hash_and_verdict():
    columns = {column["name"] for column in inspect(engine).get_columns("scans")}
    assert columns == {"id", "sha256", "verdict", "created_at"}


def test_scan_records_hash_and_verdict_but_never_content_or_name(client):
    content = b"UNIQUE-SCANNER-CONTENT-4f1c9 do not store me"
    body = scan(client, content, "secret-merger-plan.txt").json()

    with SessionLocal() as db:
        row = db.scalars(select(Scan).order_by(Scan.id.desc())).first()
        activity = db.scalars(select(ActivityLog).order_by(ActivityLog.id.desc())).first()
    assert (row.sha256, row.verdict) == (body["sha256"], "Clean")
    assert activity.section == "scanner" and activity.lab_number == 9
    assert activity.detail == {"cipher": "file-scan", "mode": "clean", "input_length": 0}

    dump = db_dump()
    assert "UNIQUE-SCANNER-CONTENT" not in dump
    assert "secret-merger-plan" not in dump
    assert body["md5"] not in dump        # only the SHA-256 is kept


def test_scans_feed_the_dashboard(client):
    def tiles():
        return {t["key"]: t["value"] for t in client.get("/api/dashboard/overview").json()["tiles"]}

    before = tiles()
    scan(client, lab09_malware.eicar_bytes(), "eicar.txt")
    after = tiles()
    assert after["scans"] == before["scans"] + 1
    assert after["threats"] == before["threats"] + 1


# --- upload limits: 20 MB here, 10 MB everywhere else --------------------------------------

def test_scanner_limit_setting_is_20_mb():
    assert settings.scanner_max_upload_mb == 20 and settings.scanner_max_upload_bytes == 20 * MB
    assert settings.max_upload_mb == 10


def test_file_of_exactly_20_mb_is_accepted(client):
    response = scan(client, b"\0" * (20 * MB))
    assert response.status_code == 200
    assert response.json()["size"] == 20 * MB


def test_file_over_20_mb_is_rejected_with_413(client):
    response = scan(client, b"\0" * (20 * MB + 1))
    assert response.status_code == 413
    assert response.json() == {"detail": "File too large — the limit is 20 MB."}


def test_oversized_scanner_body_rejected_from_content_length(client):
    response = scan(client, b"\0" * (21 * MB))
    assert response.status_code == 413
    assert response.json() == {"detail": "File too large — the limit is 20 MB."}


def test_oversized_chunked_scanner_body_rejected_while_streaming(client):
    def chunks():
        for _ in range(22):
            yield b"\0" * MB   # 22 MB, sent without a Content-Length header

    response = client.post(URL, content=chunks(), headers={"content-type": "multipart/form-data; boundary=x"})
    assert response.status_code == 413


@pytest.mark.parametrize("path, extra", [
    ("/api/crypto/hash/file", {}),
    ("/api/crypto/aes/encrypt-file", {"password": "pw"}),
    ("/api/stego/capacity", {}),
    ("/api/scanner/file/", {}),        # only the exact scanner path gets 20 MB
])
def test_other_routes_keep_the_10_mb_limit(client, path, extra):
    response = client.post(path, files={"file": ("big.bin", b"\0" * (15 * MB))}, data=extra)
    assert response.status_code == 413
    assert response.json() == {"detail": "File too large — the limit is 10 MB."}


def test_uploads_up_to_20_mb_stay_in_memory():
    assert MultiPartParser.spool_max_size >= settings.scanner_max_upload_bytes


def test_a_19_mb_upload_never_touches_the_disk(client, monkeypatch):
    rollovers = []
    original = tempfile.SpooledTemporaryFile.rollover

    def spy(self):
        rollovers.append(True)
        return original(self)

    monkeypatch.setattr(tempfile.SpooledTemporaryFile, "rollover", spy)
    response = scan(client, b"\x01" * (19 * MB), "big.bin")
    assert response.status_code == 200
    assert rollovers == []          # the upload was never moved to a temporary file on disk
