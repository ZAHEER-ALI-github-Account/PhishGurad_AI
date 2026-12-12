"""Tests for the Cryptography API routes (/api/crypto)."""

import base64
import json
import logging

import pytest
from fastapi.testclient import TestClient
from starlette.formparsers import MultiPartParser

from app.config import settings
from app.database import SessionLocal, engine
from app.main import app
from app.models import ActivityLog

API = "/api/crypto"
SHA256_HELLO = "185f8db32271fe25f561a6fc938b2e264306ec304eda518007d1764826381969"
TEN_MB = 10 * 1024 * 1024

# (cipher, key params, plaintext, expected ciphertext, expected decrypt output)
CLASSICAL_CASES = [
    ("reverse", {}, "Hello, World!", "!dlroW ,olleH", "Hello, World!"),
    ("caesar", {"shift": 3}, "Hello, World!", "Khoor, Zruog!", "Hello, World!"),
    ("atbash", {}, "HELLO", "SVOOL", "HELLO"),
    ("affine", {"a": 5, "b": 8}, "AFFINECIPHER", "IHHWVCSWFRCP", "AFFINECIPHER"),
    ("vigenere", {"key": "LEMON"}, "ATTACKATDAWN", "LXFOPVEFRNHR", "ATTACKATDAWN"),
    ("playfair", {"key": "MONARCHY"}, "INSTRUMENTS", "GATLMZCLRQXA", "INSTRUMENTSX"),
    ("railfence", {"rails": 3}, "WEAREDISCOVEREDFLEEATONCE", "WECRLTEERDSOEEFEAOCAIVDEN",
     "WEAREDISCOVEREDFLEEATONCE"),
    ("columnar", {"key": "ZEBRAS"}, "WEAREDISCOVEREDFLEEATONCE", "EVLNXACDTXESEAXROFOXDEECXWIREE",
     "WEAREDISCOVEREDFLEEATONCEXXXXX"),
]


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture(scope="module")
def rsa_keys(client):
    response = client.post(f"{API}/rsa/keygen", json={"bits": 2048})
    assert response.status_code == 200
    return response.json()


# --- Classical ciphers -------------------------------------------------------

@pytest.mark.parametrize("cipher, key, plaintext, ciphertext, decrypted", CLASSICAL_CASES)
def test_classical_round_trip_through_api(client, cipher, key, plaintext, ciphertext, decrypted):
    enc = client.post(f"{API}/classical/{cipher}/encrypt", json={"text": plaintext, **key})
    assert enc.status_code == 200, enc.text
    body = enc.json()
    assert set(body) == {"cipher", "mode", "input", "output", "key_info", "steps", "category", "security_note"}
    assert (body["cipher"], body["mode"], body["input"], body["output"]) == (cipher, "encrypt", plaintext, ciphertext)
    assert body["key_info"] == key
    assert body["steps"] and all(set(s) == {"title", "detail", "data"} for s in body["steps"])
    assert body["category"].startswith("classical-")
    assert "Educational — not secure" in body["security_note"]

    dec = client.post(f"{API}/classical/{cipher}/decrypt", json={"text": body["output"], **key})
    assert dec.status_code == 200, dec.text
    assert dec.json()["mode"] == "decrypt"
    assert dec.json()["output"] == decrypted


def test_classical_without_steps(client):
    body = client.post(f"{API}/classical/caesar/encrypt",
                       json={"text": "HELLO", "shift": 3, "include_steps": False}).json()
    assert body["output"] == "KHOOR" and body["steps"] == []


def test_unknown_cipher_is_404(client):
    response = client.post(f"{API}/classical/enigma/encrypt", json={"text": "HELLO"})
    assert response.status_code == 404
    assert "caesar" in response.json()["detail"]


def test_missing_key_parameter_is_422(client):
    response = client.post(f"{API}/classical/caesar/encrypt", json={"text": "HELLO"})
    assert response.status_code == 422
    assert response.json()["detail"] == "Caesar needs: shift."


def test_invalid_key_is_400_with_friendly_message(client):
    response = client.post(f"{API}/classical/caesar/encrypt", json={"text": "HELLO", "shift": 30})
    assert response.status_code == 400
    assert response.json()["detail"].startswith("Shift must be from 1 to 25")


def test_oversized_text_is_422_and_not_echoed(client):
    response = client.post(f"{API}/classical/caesar/encrypt", json={"text": "Q" * 10_001, "shift": 3})
    assert response.status_code == 422
    assert "QQQQQQQQQQ" not in response.text
    assert response.json()["detail"][0]["loc"] == ["body", "text"]


def test_text_at_the_limit_is_accepted(client):
    response = client.post(f"{API}/classical/reverse/encrypt", json={"text": "Q" * 10_000, "include_steps": False})
    assert response.status_code == 200


def test_caesar_bruteforce(client):
    response = client.post(f"{API}/classical/caesar/bruteforce", json={"text": "Khoor, Zruog!"})
    results = response.json()["results"]
    assert len(results) == 25
    assert {"shift", "text", "score"} == set(results[0])


def test_caesar_crack(client):
    sentence = "Information security protects the confidentiality, integrity and availability of our data."
    encrypted = client.post(f"{API}/classical/caesar/encrypt",
                            json={"text": sentence, "shift": 7, "include_steps": False}).json()["output"]
    body = client.post(f"{API}/classical/caesar/crack", json={"text": encrypted}).json()
    assert body["shift"] == 7
    assert body["plaintext"] == sentence
    assert body["confidence"] > 0.5


def test_caesar_crack_without_letters_is_400(client):
    assert client.post(f"{API}/classical/caesar/crack", json={"text": "123 !?"}).status_code == 400


def test_playfair_square(client):
    body = client.post(f"{API}/playfair/square", json={"key": "MONARCHY"}).json()
    assert body["square"][0] == ["M", "O", "N", "A", "R"]


def test_frequency_analysis(client):
    body = client.post(f"{API}/analysis/frequency", json={"text": "Hello, World!"}).json()
    assert body["total_letters"] == 10
    assert body["counts"]["L"] == 3
    assert body["percentages"]["L"] == 30.0
    assert body["english"]["E"] == 12.702
    assert body["chi_squared"] is not None and body["index_of_coincidence"] is not None


def test_frequency_with_no_letters(client):
    body = client.post(f"{API}/analysis/frequency", json={"text": "123"}).json()
    assert body["total_letters"] == 0 and body["chi_squared"] is None


# --- Encoding ----------------------------------------------------------------

@pytest.mark.parametrize("fmt", ["base64", "hex", "binary"])
def test_encode_decode_round_trip(client, fmt):
    text = "سلام PhishGuard 🔐"
    encoded = client.post(f"{API}/encode/{fmt}", json={"text": text}).json()
    assert encoded["note"] == "Encoding is NOT encryption — anyone can reverse it without a key."
    decoded = client.post(f"{API}/decode/{fmt}", json={"data": encoded["output"]}).json()
    assert decoded["output"] == text


def test_unknown_encoding_format_is_404(client):
    assert client.post(f"{API}/encode/rot13", json={"text": "hi"}).status_code == 404


def test_invalid_encoded_data_is_400(client):
    response = client.post(f"{API}/decode/hex", json={"data": "zz"})
    assert response.status_code == 400
    assert "hex" in response.json()["detail"]


# --- Hashing and HMAC --------------------------------------------------------

def test_hash_text(client):
    body = client.post(f"{API}/hash", json={"text": "Hello", "algorithm": "sha256"}).json()
    assert body["hash"] == SHA256_HELLO and body["broken"] is False


def test_hash_md5_is_flagged_broken(client):
    body = client.post(f"{API}/hash", json={"text": "Hello", "algorithm": "md5"}).json()
    assert body["hash"] == "8b1a9953c4611296a827abf8c47804d7"
    assert body["broken"] is True and "Educational — not secure" in body["security_note"]


def test_hash_unknown_algorithm_is_400(client):
    assert client.post(f"{API}/hash", json={"text": "Hello", "algorithm": "crc32"}).status_code == 400


def test_hash_file(client):
    response = client.post(f"{API}/hash/file", files={"file": ("hello.txt", b"Hello")}, data={"algorithm": "sha256"})
    assert response.status_code == 200
    assert response.json()["hash"] == SHA256_HELLO
    assert response.json()["filename"] == "hello.txt"
    assert response.json()["size"] == 5


def test_avalanche(client):
    body = client.post(f"{API}/hash/avalanche", json={"a": "Hello", "b": "hello"}).json()
    assert 30 <= body["percent"] <= 70 and body["input_differing_bits"] == 1


def test_hmac_create_and_verify(client):
    mac = client.post(f"{API}/hmac/create", json={"message": "pay 100", "key": "k3y"}).json()["mac"]
    assert client.post(f"{API}/hmac/verify", json={"message": "pay 100", "key": "k3y", "mac": mac}).json()["valid"]
    assert not client.post(f"{API}/hmac/verify", json={"message": "pay 900", "key": "k3y", "mac": mac}).json()["valid"]
    assert not client.post(f"{API}/hmac/verify", json={"message": "pay 100", "key": "nope", "mac": mac}).json()["valid"]


# --- AES ---------------------------------------------------------------------

def test_aes_key(client):
    body = client.post(f"{API}/aes/key").json()
    assert len(base64.b64decode(body["key"])) == 32 and body["bits"] == 256


def test_aes_text_round_trip_with_password(client):
    enc = client.post(f"{API}/aes/encrypt", json={"text": "Meet at 10", "password": "pw-123"}).json()
    assert enc["algorithm"] == "AES-256-GCM" and enc["kdf"] == "scrypt"
    dec = client.post(f"{API}/aes/decrypt", json={"token": enc["token"], "password": "pw-123"})
    assert dec.json() == {"text": "Meet at 10"}


def test_aes_text_round_trip_with_key(client):
    key = client.post(f"{API}/aes/key").json()["key"]
    token = client.post(f"{API}/aes/encrypt", json={"text": "Meet at 10", "key": key}).json()["token"]
    assert client.post(f"{API}/aes/decrypt", json={"token": token, "key": key}).json()["text"] == "Meet at 10"


def test_aes_wrong_password_is_400(client):
    token = client.post(f"{API}/aes/encrypt", json={"text": "Meet at 10", "password": "pw-123"}).json()["token"]
    response = client.post(f"{API}/aes/decrypt", json={"token": token, "password": "wrong"})
    assert response.status_code == 400
    assert response.json() == {"detail": "Decryption failed: wrong key or data was modified"}


def test_aes_tampered_token_is_400(client):
    key = client.post(f"{API}/aes/key").json()["key"]
    raw = bytearray(base64.b64decode(client.post(f"{API}/aes/encrypt", json={"text": "hi", "key": key}).json()["token"]))
    raw[-1] ^= 0x01
    response = client.post(f"{API}/aes/decrypt", json={"token": base64.b64encode(bytes(raw)).decode(), "key": key})
    assert response.status_code == 400


@pytest.mark.parametrize("credentials", [{}, {"password": "p", "key": "a2V5"}])
def test_aes_needs_exactly_one_of_password_or_key(client, credentials):
    assert client.post(f"{API}/aes/encrypt", json={"text": "hi", **credentials}).status_code == 400


def test_aes_file_round_trip_downloads(client):
    original = b"%PDF-1.7 quarterly report\n" * 1000
    enc = client.post(f"{API}/aes/encrypt-file", files={"file": ("report.pdf", original)}, data={"password": "pw"})
    assert enc.status_code == 200
    assert enc.headers["content-type"] == "application/octet-stream"
    assert 'filename="report.pdf.pgenc"' in enc.headers["content-disposition"]
    assert enc.content.startswith(b"PGAI")

    dec = client.post(f"{API}/aes/decrypt-file", files={"file": ("report.pdf.pgenc", enc.content)},
                      data={"password": "pw"})
    assert dec.status_code == 200
    assert dec.content == original
    assert 'filename="report.pdf"' in dec.headers["content-disposition"]


def test_aes_file_wrong_password_is_400(client):
    enc = client.post(f"{API}/aes/encrypt-file", files={"file": ("a.txt", b"secret")}, data={"password": "pw"})
    response = client.post(f"{API}/aes/decrypt-file", files={"file": ("a.txt.pgenc", enc.content)},
                           data={"password": "wrong"})
    assert response.status_code == 400
    assert "Decryption failed" in response.json()["detail"]


def test_aes_decrypt_file_rejects_non_pgai(client):
    response = client.post(f"{API}/aes/decrypt-file", files={"file": ("x.pdf", b"%PDF-1.7")}, data={"password": "pw"})
    assert response.status_code == 400
    assert "PGAI" in response.json()["detail"]


def test_unsafe_upload_name_is_sanitised(client):
    enc = client.post(f"{API}/aes/encrypt-file", files={"file": ("..\\..\\evil<name>.txt", b"x")}, data={"password": "pw"})
    disposition = enc.headers["content-disposition"]
    assert 'filename="evilname.txt.pgenc"' in disposition
    assert ".." not in disposition and "\\" not in disposition


# --- Upload size limit (10 MB) and in-memory uploads ----------------------------

def test_upload_limit_setting_is_10_mb():
    assert settings.max_upload_mb == 10 and settings.max_upload_bytes == TEN_MB


def test_file_of_exactly_10_mb_is_accepted(client):
    response = client.post(f"{API}/hash/file", files={"file": ("big.bin", b"\0" * TEN_MB)})
    assert response.status_code == 200
    assert response.json()["size"] == TEN_MB


@pytest.mark.parametrize("endpoint", ["/aes/encrypt-file", "/aes/decrypt-file", "/hash/file"])
def test_file_over_10_mb_is_rejected_with_413(client, endpoint):
    response = client.post(f"{API}{endpoint}", files={"file": ("big.bin", b"\0" * (TEN_MB + 1))},
                           data={"password": "pw"})
    assert response.status_code == 413
    assert response.json() == {"detail": "File too large — the limit is 10 MB."}


def test_oversized_body_rejected_from_content_length(client):
    response = client.post(f"{API}/hash/file", files={"file": ("huge.bin", b"\0" * (11 * 1024 * 1024))})
    assert response.status_code == 413


def test_oversized_chunked_body_rejected_while_streaming(client):
    def chunks():
        for _ in range(12):
            yield b"\0" * (1024 * 1024)   # 12 MB, sent without a Content-Length header

    response = client.post(f"{API}/hash", content=chunks(), headers={"content-type": "application/json"})
    assert response.status_code == 413


def test_uploads_are_kept_in_memory_not_spooled_to_disk():
    assert MultiPartParser.spool_max_size >= settings.max_upload_bytes


# --- ECB demo ----------------------------------------------------------------

def test_ecb_demo(client):
    body = client.post(f"{API}/aes/ecb-demo", json={"text": "YELLOW SUBMARINE", "repeats": 3}).json()
    assert body["insecure"] is True
    assert body["ecb_repeated_blocks"] == 2 and body["gcm_repeated_blocks"] == 0


# --- RSA, textbook and hybrid ------------------------------------------------

def test_rsa_keygen_returns_keys_once(client, rsa_keys):
    assert rsa_keys["public_pem"].startswith("-----BEGIN PUBLIC KEY-----")
    assert rsa_keys["private_pem"].startswith("-----BEGIN PRIVATE KEY-----")
    assert rsa_keys["bits"] == 2048
    assert "not stored" in rsa_keys["note"].lower()


def test_rsa_encrypt_decrypt(client, rsa_keys):
    token = client.post(f"{API}/rsa/encrypt", json={"text": "short secret", "public_pem": rsa_keys["public_pem"]}).json()["token"]
    response = client.post(f"{API}/rsa/decrypt", json={"token": token, "private_pem": rsa_keys["private_pem"]})
    assert response.json() == {"text": "short secret"}


def test_rsa_too_long_text_suggests_hybrid(client, rsa_keys):
    response = client.post(f"{API}/rsa/encrypt", json={"text": "x" * 191, "public_pem": rsa_keys["public_pem"]})
    assert response.status_code == 400 and "Hybrid" in response.json()["detail"]


def test_rsa_wrong_private_key_is_400(client, rsa_keys):
    other = client.post(f"{API}/rsa/keygen", json={"bits": 2048}).json()
    token = client.post(f"{API}/rsa/encrypt", json={"text": "hi", "public_pem": rsa_keys["public_pem"]}).json()["token"]
    response = client.post(f"{API}/rsa/decrypt", json={"token": token, "private_pem": other["private_pem"]})
    assert response.status_code == 400


def test_rsa_protected_key(client):
    keys = client.post(f"{API}/rsa/keygen", json={"bits": 2048, "password": "vault"}).json()
    assert keys["encrypted"] is True
    token = client.post(f"{API}/rsa/encrypt", json={"text": "hi", "public_pem": keys["public_pem"]}).json()["token"]
    ok = client.post(f"{API}/rsa/decrypt", json={"token": token, "private_pem": keys["private_pem"], "password": "vault"})
    assert ok.json() == {"text": "hi"}
    bad = client.post(f"{API}/rsa/decrypt", json={"token": token, "private_pem": keys["private_pem"], "password": "x"})
    assert bad.status_code == 400


def test_rsa_keygen_invalid_size_is_422(client):
    assert client.post(f"{API}/rsa/keygen", json={"bits": 1024}).status_code == 422


def test_textbook_rsa(client):
    body = client.post(f"{API}/rsa/textbook", json={"p": 61, "q": 53, "e": 17, "m": 65}).json()
    assert (body["n"], body["phi"], body["d"], body["c"], body["decrypted"]) == (3233, 3120, 2753, 2790, 65)
    assert body["insecure"] is True


def test_textbook_rsa_bad_e_is_400(client):
    response = client.post(f"{API}/rsa/textbook", json={"p": 61, "q": 53, "e": 4, "m": 65})
    assert response.status_code == 400 and "Try e = 7" in response.json()["detail"]


def test_hybrid_round_trip(client, rsa_keys):
    text = ("Hybrid encryption through the API. " * 200)[:5000]
    enc = client.post(f"{API}/hybrid/encrypt", json={"text": text, "public_pem": rsa_keys["public_pem"]}).json()
    assert set(enc["package"]) == {"wrapped_key", "nonce", "ciphertext"}
    dec = client.post(f"{API}/hybrid/decrypt", json={"package": enc["package"], "private_pem": rsa_keys["private_pem"]})
    assert dec.json() == {"text": text}


# --- Signatures --------------------------------------------------------------

@pytest.mark.parametrize("algorithm", ["ed25519", "rsa-pss"])
def test_sign_and_verify_valid_and_tampered(client, algorithm):
    keys = client.post(f"{API}/sign/keygen", json={"algorithm": algorithm}).json()
    assert keys["algorithm"] == algorithm and "not stored" in keys["note"].lower()
    message = "I approve the 500,000 PKR budget."
    signature = client.post(f"{API}/sign", json={"message": message, "private_pem": keys["private_pem"]}).json()["signature"]

    def verify(msg, sig):
        return client.post(f"{API}/verify", json={"message": msg, "signature": sig, "public_pem": keys["public_pem"]}).json()

    assert verify(message, signature) == {"valid": True}
    assert verify(message.replace("500", "900"), signature) == {"valid": False}
    raw = bytearray(base64.b64decode(signature))
    raw[3] ^= 0x01
    assert verify(message, base64.b64encode(bytes(raw)).decode()) == {"valid": False}


# --- Overview endpoints ------------------------------------------------------

def test_cipher_list(client):
    items = {item["id"]: item for item in client.get(f"{API}/ciphers").json()}
    for cipher in ["reverse", "caesar", "playfair", "vigenere", "affine", "railfence", "columnar", "atbash"]:
        assert items[cipher]["security"] == "educational"
    assert items["caesar"]["lab"] == 5 and items["caesar"]["key_params"] == ["shift"]
    assert items["playfair"]["lab"] == 6
    assert items["md5"]["security"] == "broken"
    assert items["aes-256-gcm"]["security"] == "secure" and items["aes-256-gcm"]["category"] == "symmetric"
    assert items["base64"]["security"] == "not-encryption"
    assert {item["category"] for item in items.values()} == {
        "classical-substitution", "classical-transposition", "encoding", "hashing", "symmetric", "asymmetric", "signature",
    }


def test_compare_table_with_live_speed(client):
    body = client.get(f"{API}/compare").json()
    assert body["sample_bytes"] == 1024
    rows = {row["id"]: row for row in body["rows"]}
    for cipher in ["caesar", "playfair", "columnar", "aes-256-gcm", "sha256", "hybrid", "ed25519"]:
        assert rows[cipher]["ms_per_kb"] > 0
    assert rows["rsa-oaep"]["ms_per_kb"] is None
    assert rows["aes-256-gcm"]["security_bits"] == 256


def test_all_endpoints_are_in_the_docs(client):
    paths = client.get("/openapi.json").json()["paths"]
    expected = [
        "/ciphers", "/compare",
        "/classical/{cipher}/encrypt", "/classical/{cipher}/decrypt",
        "/classical/caesar/bruteforce", "/classical/caesar/crack", "/playfair/square", "/analysis/frequency",
        "/encode/{fmt}", "/decode/{fmt}",
        "/hash", "/hash/file", "/hash/avalanche", "/hmac/create", "/hmac/verify",
        "/aes/key", "/aes/encrypt", "/aes/decrypt", "/aes/encrypt-file", "/aes/decrypt-file", "/aes/ecb-demo",
        "/rsa/keygen", "/rsa/encrypt", "/rsa/decrypt", "/rsa/textbook",
        "/hybrid/encrypt", "/hybrid/decrypt",
        "/sign/keygen", "/sign", "/verify",
    ]
    missing = [path for path in expected if f"{API}{path}" not in paths]
    assert missing == []
    assert client.get("/docs").status_code == 200


def test_download_file_name_header_is_readable_cross_origin(client):
    response = client.post(f"{API}/aes/encrypt-file", files={"file": ("a.txt", b"x")}, data={"password": "pw"},
                           headers={"Origin": "http://localhost:5173"})
    assert "content-disposition" in response.headers["access-control-expose-headers"].lower()


def test_crypto_responses_are_not_cached(client):
    assert client.post(f"{API}/aes/key").headers["cache-control"] == "no-store"
    assert client.post(f"{API}/sign/keygen", json={}).headers["cache-control"] == "no-store"


# --- R5: nothing secret is ever logged or stored ------------------------------

def test_no_plaintext_passwords_or_private_keys_are_logged_or_stored(client, caplog):
    caplog.set_level(logging.DEBUG)
    plaintext = "PLAINTEXT-MARKER-7f3a9c Meet at the lab"
    password = "PASSWORD-MARKER-91be22"
    key_password = "KEYPASS-MARKER-5d0c1e"
    hmac_key = "HMACKEY-MARKER-a8f310"
    filename = "FILENAME-MARKER-report.txt"

    with SessionLocal() as db:
        before = db.query(ActivityLog).count()

    client.post(f"{API}/classical/caesar/encrypt", json={"text": plaintext, "shift": 3})
    client.post(f"{API}/classical/vigenere/encrypt", json={"text": plaintext, "key": "SECRETKEYWORD"})
    token = client.post(f"{API}/aes/encrypt", json={"text": plaintext, "password": password}).json()["token"]
    client.post(f"{API}/aes/decrypt", json={"token": token, "password": password})
    client.post(f"{API}/aes/decrypt", json={"token": token, "password": password + "-wrong"})
    client.post(f"{API}/aes/encrypt-file", files={"file": (filename, plaintext.encode())}, data={"password": password})
    client.post(f"{API}/hmac/create", json={"message": plaintext, "key": hmac_key})
    client.post(f"{API}/hash", json={"text": plaintext})
    rsa_keys = client.post(f"{API}/rsa/keygen", json={"bits": 2048, "password": key_password}).json()
    rsa_token = client.post(f"{API}/rsa/encrypt", json={"text": plaintext, "public_pem": rsa_keys["public_pem"]}).json()["token"]
    client.post(f"{API}/rsa/decrypt", json={"token": rsa_token, "private_pem": rsa_keys["private_pem"],
                                            "password": key_password})
    sign_keys = client.post(f"{API}/sign/keygen", json={"algorithm": "ed25519"}).json()
    client.post(f"{API}/sign", json={"message": plaintext, "private_pem": sign_keys["private_pem"]})
    client.post(f"{API}/classical/caesar/encrypt", json={"text": "Z" * 10_001, "shift": 3})   # rejected input

    private_key_body = sign_keys["private_pem"].splitlines()[1]   # a line of the key's Base64
    secrets = [plaintext, password, key_password, hmac_key, filename, "SECRETKEYWORD",
               "PRIVATE KEY", private_key_body, "Z" * 50]

    # 1. Activity rows hold exactly cipher, mode and input length — nothing else.
    with SessionLocal() as db:
        rows = db.query(ActivityLog).order_by(ActivityLog.id).all()[before:]
    assert len(rows) >= 11
    for row in rows:
        assert set(row.detail) == {"cipher", "mode", "input_length"}
        assert isinstance(row.detail["input_length"], int)
    caesar_row = next(r for r in rows if r.detail["cipher"] == "caesar")
    assert caesar_row.detail == {"cipher": "caesar", "mode": "encrypt", "input_length": len(plaintext)}
    assert caesar_row.section == "crypto" and caesar_row.lab_number == 5

    # 2. Nothing secret anywhere in the database (every table, every column).
    raw = engine.raw_connection()
    try:
        dump = "\n".join(raw.driver_connection.iterdump())
    finally:
        raw.close()
    for value in secrets:
        assert value not in dump, f"found {value[:20]!r} in the database"

    # 3. Nothing secret in the application logs.
    for value in secrets:
        assert value not in caplog.text


def test_log_activity_refuses_free_text():
    from app.services.activity import log_activity

    with SessionLocal() as db:
        with pytest.raises(TypeError):
            log_activity(db, section="crypto", action="classical", cipher="Meet me at 10pm",
                         mode="encrypt", input_length=5)
        with pytest.raises(TypeError):
            log_activity(db, section="crypto", action="classical", cipher="caesar",
                         mode="encrypt", input_length="secret text")
