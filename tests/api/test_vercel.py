"""Tests for the Vercel deployment pieces: large files through Vercel Blob,
streamed responses, and the DATABASE_URL setting.

The Vercel Blob SDK is replaced by an in-memory fake, so no network is used.
"""

import io
import types

import pytest
from fastapi.testclient import TestClient
from PIL import Image

from app.config import Settings, normalize_db_url
from app.main import app
from app.security import uploads

MB = 1024 * 1024
DEMO_SAMPLE = b"PhishGuard AI harmless known-bad sample for the Lab 09 hash check\n"
PATHNAME = "uploads/0b6f1f2e-4a1c-4c55-9a4e-2f6d1b7c9e10"


class FakeBlobStore:
    """Just enough of ``vercel.blob.sync`` for the upload helper."""

    class BlobError(Exception):
        pass

    class BlobNotFoundError(BlobError):
        pass

    def __init__(self) -> None:
        self.files: dict[str, bytes] = {}
        self.accessed: list[str] = []

    def head_blob(self, pathname):
        if pathname not in self.files:
            raise self.BlobNotFoundError(pathname)
        return types.SimpleNamespace(size=len(self.files[pathname]))

    def get_blob(self, pathname, *, access):
        self.accessed.append(access)
        return types.SimpleNamespace(body=self.files[pathname])

    def delete_blob(self, pathname):
        self.files.pop(pathname, None)


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def store(monkeypatch):
    fake = FakeBlobStore()
    monkeypatch.setattr(uploads, "_blob_sdk", lambda: fake)
    return fake


# --- Large files through Vercel Blob ---------------------------------------------

def test_scanner_reads_a_private_blob_and_deletes_it(client, store):
    store.files[PATHNAME] = DEMO_SAMPLE
    response = client.post("/api/scanner/file", data={"blob_pathname": PATHNAME, "filename": "sample.txt"})
    assert response.status_code == 200
    assert response.json()["verdict"] == "Malicious"
    assert store.accessed == ["private"]
    assert PATHNAME not in store.files          # deleted straight after reading


def test_the_request_oidc_token_is_passed_to_the_blob_sdk(client, monkeypatch):
    from vercel.headers import get_headers

    seen = []
    fake = FakeBlobStore()
    fake.files[PATHNAME] = DEMO_SAMPLE
    original_get = fake.get_blob

    def get_blob(pathname, *, access):
        seen.append(dict(get_headers() or {}))
        return original_get(pathname, access=access)

    fake.get_blob = get_blob
    monkeypatch.setattr(uploads, "_blob_sdk", lambda: fake)
    response = client.post("/api/scanner/file", data={"blob_pathname": PATHNAME},
                           headers={"x-vercel-oidc-token": "oidc-abc", "cookie": "secret=1"})
    assert response.status_code == 200
    assert seen == [{"x-vercel-oidc-token": "oidc-abc"}]     # only the OIDC header, nothing else
    assert get_headers() is None                              # and only for the Blob calls


def test_blob_upload_keeps_the_original_filename(client, store):
    store.files[PATHNAME] = b"hello"
    response = client.post("/api/crypto/hash/file", data={"blob_pathname": PATHNAME, "filename": "notes.txt"})
    assert response.status_code == 200
    assert response.json()["filename"] == "notes.txt"


@pytest.mark.parametrize("pathname", [
    "https://evil.example.com/x",
    "uploads/../secrets",
    "other/0b6f1f2e-4a1c-4c55",
    "uploads/short",
    "uploads/a.b.c.d.e.f.g.h",
])
def test_only_upload_pathnames_are_accepted(client, store, pathname):
    response = client.post("/api/scanner/file", data={"blob_pathname": pathname})
    assert response.status_code == 400
    assert store.accessed == []


def test_expired_blob_gives_a_clear_error(client, store):
    response = client.post("/api/scanner/file", data={"blob_pathname": PATHNAME})
    assert response.status_code == 400
    assert "expired" in response.json()["detail"]


def test_oversized_blob_is_refused_before_download_and_deleted(client, store):
    store.files[PATHNAME] = b"\0" * (10 * MB + 1)
    response = client.post("/api/crypto/hash/file", data={"blob_pathname": PATHNAME})
    assert response.status_code == 413
    assert store.accessed == []                  # never downloaded
    assert PATHNAME not in store.files


def test_blob_errors_become_503(client, monkeypatch):
    fake = FakeBlobStore()
    fake.files[PATHNAME] = b"x"

    def broken(*_args, **_kwargs):
        raise fake.BlobError("store unavailable")

    fake.get_blob = broken
    monkeypatch.setattr(uploads, "_blob_sdk", lambda: fake)
    response = client.post("/api/scanner/file", data={"blob_pathname": PATHNAME})
    assert response.status_code == 503
    assert PATHNAME not in fake.files


def test_a_file_is_required(client):
    for url in ("/api/scanner/file", "/api/crypto/hash/file", "/api/stego/capacity"):
        response = client.post(url, data={"filename": "x.txt"})
        assert response.status_code == 422
        # Unchanged from before the Vercel conversion (REDESIGN_CONTRACT: error messages are frozen).
        assert response.json() == {"detail": [{"loc": ["body", "file"], "msg": "Field required", "type": "missing"}]}


# --- Streamed responses (no 4.5 MB response limit on Vercel) ------------------------

def test_aes_file_round_trip_over_4_5_mb_is_streamed(client):
    data = bytes(range(256)) * (5 * MB // 256)   # 5 MB
    encrypted = client.post("/api/crypto/aes/encrypt-file",
                            files={"file": ("big.bin", data)}, data={"password": "correct horse battery"})
    assert encrypted.status_code == 200
    assert "content-length" not in encrypted.headers          # streamed, not one 5 MB body
    assert 'filename="big.bin.pgenc"' in encrypted.headers["content-disposition"]
    decrypted = client.post("/api/crypto/aes/decrypt-file",
                            files={"file": ("big.bin.pgenc", encrypted.content)}, data={"password": "correct horse battery"})
    assert decrypted.status_code == 200
    assert decrypted.content == data


def test_stego_hide_streams_valid_json(client):
    buffer = io.BytesIO()
    Image.new("RGB", (64, 64), (120, 30, 200)).save(buffer, format="PNG")
    response = client.post("/api/stego/hide", files={"file": ("cat.png", buffer.getvalue(), "image/png")},
                           data={"message": "hello"})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")
    body = response.json()
    assert body["filename"] == "cat-stego.png"
    assert body["payload_bytes"] > 0 and body["image_png_base64"]


# --- DATABASE_URL ---------------------------------------------------------------------

@pytest.mark.parametrize(("url", "expected"), [
    ("postgres://u:p@host/db?sslmode=require", "postgresql+psycopg://u:p@host/db?sslmode=require"),
    ("postgresql://u:p@host/db", "postgresql+psycopg://u:p@host/db"),
    ("postgresql+psycopg://u:p@host/db", "postgresql+psycopg://u:p@host/db"),
    ("sqlite:///./phishguard.db", "sqlite:///./phishguard.db"),
])
def test_normalize_db_url(url, expected):
    assert normalize_db_url(url) == expected


def test_database_url_is_used_when_pg_db_url_is_not_set(monkeypatch):
    monkeypatch.delenv("PG_DB_URL", raising=False)
    monkeypatch.setenv("DATABASE_URL", "postgres://u:p@neon.example/db")
    assert Settings(_env_file=None).db_url == "postgresql+psycopg://u:p@neon.example/db"


def test_pg_db_url_wins_over_database_url(monkeypatch):
    monkeypatch.setenv("PG_DB_URL", "sqlite:///:memory:")
    monkeypatch.setenv("DATABASE_URL", "postgres://u:p@neon.example/db")
    assert Settings(_env_file=None).db_url == "sqlite:///:memory:"
