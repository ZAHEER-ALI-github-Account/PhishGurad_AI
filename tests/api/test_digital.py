"""Tests for the Digital Security routes: threats / checklist (Lab 02) and steganography (Lab 12)."""

import base64
import io
import struct
import zlib

import numpy as np
import pytest
from fastapi.testclient import TestClient
from PIL import Image

from app.database import engine
from app.labs import lab02_threats
from app.main import app


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as test_client:
        yield test_client


def png_bytes(image: Image.Image) -> bytes:
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


def noise_png(width=80, height=60, seed=5) -> bytes:
    rng = np.random.default_rng(seed)
    return png_bytes(Image.fromarray(rng.integers(0, 256, (height, width, 3), dtype=np.uint8)))


def upload(data: bytes, name: str = "photo.png") -> dict:
    return {"file": (name, data, "image/png")}


def db_dump() -> str:
    raw = engine.raw_connection()
    try:
        return "\n".join(raw.driver_connection.iterdump())
    finally:
        raw.close()


# --- Lab 02 --------------------------------------------------------------------

def test_threat_library(client):
    threats = client.get("/api/threats").json()
    assert len(threats) >= 12
    assert {"phishing", "ransomware", "sql-injection", "xss", "mitm", "dos"} <= {t["id"] for t in threats}
    assert set(threats[0]) == {"id", "name", "category", "description", "example", "prevention", "related_lab"}


def test_threat_category_filter(client):
    malware = client.get("/api/threats", params={"category": "malware"}).json()
    assert malware and all(t["category"] == "Malware" for t in malware)


def test_checklist_round_trip(client):
    questions = client.get("/api/threats/checklist").json()
    assert len(questions) == 15
    all_yes = client.post("/api/threats/checklist", json={"answers": {q["id"]: True for q in questions}}).json()
    assert all_yes["score"] == 100 and all_yes["risk_level"] == "Low"
    all_no = client.post("/api/threats/checklist", json={"answers": {q["id"]: False for q in questions}}).json()
    assert all_no["score"] == 0 and all_no["risk_level"] == "High" and len(all_no["vulnerabilities"]) == 15


def test_checklist_needs_every_answer(client):
    partial = {q["id"]: True for q in lab02_threats.CHECKLIST[:10]}
    response = client.post("/api/threats/checklist", json={"answers": partial})
    assert response.status_code == 400 and "answer every question" in response.json()["detail"]


def test_checklist_answers_must_be_true_or_false(client):
    answers = {q["id"]: True for q in lab02_threats.CHECKLIST}
    answers["mfa"] = "yes"
    assert client.post("/api/threats/checklist", json={"answers": answers}).status_code == 422


# --- Lab 12 --------------------------------------------------------------------

def test_capacity(client):
    body = client.post("/api/stego/capacity", files=upload(noise_png())).json()
    assert body["capacity_bytes"] == 80 * 60 * 3 // 8 - 4


def test_hide_then_reveal(client):
    hidden = client.post("/api/stego/hide", files=upload(noise_png(), "holiday.png"),
                         data={"message": "STEGO-MARKER meet at noon"})
    assert hidden.status_code == 200
    body = hidden.json()
    assert body["filename"] == "holiday-stego.png" and body["encrypted"] is False
    stego_png = base64.b64decode(body["image_png_base64"])
    assert stego_png.startswith(b"\x89PNG")
    assert base64.b64decode(body["diff_png_base64"]).startswith(b"\x89PNG")

    revealed = client.post("/api/stego/reveal", files=upload(stego_png))
    assert revealed.json() == {"message": "STEGO-MARKER meet at noon", "encrypted": False,
                               "payload_bytes": len("STEGO-MARKER meet at noon")}


def test_encrypt_then_hide(client):
    body = client.post("/api/stego/hide", files=upload(noise_png()),
                       data={"message": "secret plan", "password": "STEGO-PW-91"}).json()
    stego_png = base64.b64decode(body["image_png_base64"])
    assert body["encrypted"] is True
    no_pw = client.post("/api/stego/reveal", files=upload(stego_png))
    assert no_pw.status_code == 400 and "encrypted" in no_pw.json()["detail"]
    wrong = client.post("/api/stego/reveal", files=upload(stego_png), data={"password": "nope"})
    assert wrong.status_code == 400 and "Decryption failed" in wrong.json()["detail"]
    right = client.post("/api/stego/reveal", files=upload(stego_png), data={"password": "STEGO-PW-91"})
    assert right.json()["message"] == "secret plan"


@pytest.mark.parametrize("image", [
    png_bytes(Image.new("RGB", (50, 50), "black")),     # all LSBs zero → length 0
    noise_png(seed=11),                                  # random LSBs → impossible length
    png_bytes(Image.new("P", (50, 50))),                 # palette image, nothing hidden
])
def test_reveal_without_hidden_message_is_400_never_500(client, image):
    response = client.post("/api/stego/reveal", files=upload(image))
    assert response.status_code == 400
    assert response.json() == {"detail": "No hidden message found in this image."}


def test_jpeg_is_refused_with_an_explanation(client):
    buffer = io.BytesIO()
    Image.new("RGB", (40, 40), "white").save(buffer, format="JPEG")
    response = client.post("/api/stego/hide", files=upload(buffer.getvalue(), "photo.jpg"), data={"message": "hi"})
    assert response.status_code == 400 and "JPEG compression" in response.json()["detail"]


def test_damaged_and_huge_images_are_400_not_500(client):
    def chunk(kind, payload):
        return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", zlib.crc32(kind + payload))
    bomb = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 30000, 30000, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(b"")) + chunk(b"IEND", b""))
    for data in (noise_png()[:150], bomb, b"plain text, not an image"):
        response = client.post("/api/stego/reveal", files=upload(data))
        assert response.status_code == 400, response.text


def test_over_capacity_is_400(client):
    tiny = png_bytes(Image.new("RGB", (8, 8), "white"))      # capacity 20 bytes
    response = client.post("/api/stego/hide", files=upload(tiny), data={"message": "x" * 50})
    assert response.status_code == 400 and "can hide only 20" in response.json()["detail"]


def test_empty_message_is_422(client):
    assert client.post("/api/stego/hide", files=upload(noise_png()), data={"message": ""}).status_code == 422


def test_hidden_messages_and_passwords_are_never_stored(client):
    client.post("/api/stego/hide", files=upload(noise_png()), data={"message": "NEVER-STORE-ME-42"})
    client.post("/api/stego/hide", files=upload(noise_png()), data={"message": "x", "password": "NEVER-STORE-PW-42"})
    dump = db_dump()
    assert "NEVER-STORE-ME-42" not in dump and "NEVER-STORE-PW-42" not in dump
