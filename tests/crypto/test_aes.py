"""Tests for AES-256-GCM encryption, key derivation and the ECB demo (Lab 04)."""

import ast
import base64
import hashlib
import os
from pathlib import Path

import pytest

from app.crypto.modern import aes
from app.crypto.modern.aes import DecryptionError

PASSWORD = "correct horse battery staple"
MESSAGE = "Meet at the SMIU lab at 10:00 — bring the report."
TEXT_HEADER = 1 + aes.SALT_SIZE + aes.NONCE_SIZE            # version + salt + nonce
FILE_HEADER = len(aes.FILE_MAGIC) + TEXT_HEADER             # "PGAI" + the same


def _flip_byte(token: str, index: int) -> str:
    """Return the token with one bit of the byte at ``index`` flipped."""
    raw = bytearray(base64.b64decode(token))
    raw[index] ^= 0x01
    return base64.b64encode(bytes(raw)).decode("ascii")


# --- Keys and key derivation -------------------------------------------------

def test_generate_key_is_32_random_bytes_base64():
    key = aes.generate_key()
    assert len(base64.b64decode(key, validate=True)) == 32
    assert aes.generate_key() != key


def test_derive_key_scrypt_matches_independent_implementation():
    salt = os.urandom(16)
    expected = hashlib.scrypt(PASSWORD.encode(), salt=salt, n=2**15, r=8, p=1,
                              maxmem=64 * 1024 * 1024, dklen=32)
    assert aes.derive_key(PASSWORD, salt) == expected
    assert aes.derive_key(PASSWORD, salt, kdf="scrypt") == expected


def test_derive_key_pbkdf2_matches_independent_implementation():
    salt = os.urandom(16)
    expected = hashlib.pbkdf2_hmac("sha256", PASSWORD.encode(), salt, 600_000, dklen=32)
    assert aes.derive_key(PASSWORD, salt, kdf="pbkdf2") == expected


def test_derive_key_salt_changes_the_key():
    assert aes.derive_key(PASSWORD, b"A" * 16) != aes.derive_key(PASSWORD, b"B" * 16)


@pytest.mark.parametrize("password, salt, kdf", [
    ("", b"S" * 16, "scrypt"),          # empty password
    (None, b"S" * 16, "scrypt"),        # not text
    (PASSWORD, b"short", "scrypt"),     # salt under 16 bytes
    (PASSWORD, "S" * 16, "scrypt"),     # salt not bytes
    (PASSWORD, b"S" * 16, "md5"),       # unknown KDF
])
def test_derive_key_rejects_bad_input(password, salt, kdf):
    with pytest.raises(ValueError):
        aes.derive_key(password, salt, kdf=kdf)


# --- Text encryption ---------------------------------------------------------

@pytest.mark.parametrize("text", [MESSAGE, "", "سلام دنیا 🔐", "x" * 10_000])
def test_round_trip_with_password(text):
    token = aes.encrypt_text(text, password=PASSWORD)
    assert aes.decrypt_text(token, password=PASSWORD) == text


@pytest.mark.parametrize("text", [MESSAGE, "", "سلام دنیا 🔐"])
def test_round_trip_with_key(text):
    key = aes.generate_key()
    assert aes.decrypt_text(aes.encrypt_text(text, key=key), key=key) == text


def test_round_trip_with_raw_key_bytes():
    key = os.urandom(32)
    assert aes.decrypt_text(aes.encrypt_text(MESSAGE, key=key), key=key) == MESSAGE


def test_token_layout():
    raw = base64.b64decode(aes.encrypt_text(MESSAGE, key=aes.generate_key()))
    assert raw[0] == aes.VERSION == 1
    assert len(raw) == TEXT_HEADER + len(MESSAGE.encode()) + aes.TAG_SIZE


def test_same_plaintext_twice_gives_different_ciphertext():
    key = aes.generate_key()
    first, second = aes.encrypt_text(MESSAGE, key=key), aes.encrypt_text(MESSAGE, key=key)
    assert first != second
    # A fresh nonce every call (bytes 17–28 of the token).
    assert base64.b64decode(first)[17:29] != base64.b64decode(second)[17:29]
    assert aes.encrypt_text(MESSAGE, password=PASSWORD) != aes.encrypt_text(MESSAGE, password=PASSWORD)


def test_wrong_password_raises_decryption_error():
    token = aes.encrypt_text(MESSAGE, password=PASSWORD)
    with pytest.raises(DecryptionError, match="^Decryption failed: wrong key or data was modified$"):
        aes.decrypt_text(token, password="wrong password")


def test_wrong_key_raises_decryption_error():
    token = aes.encrypt_text(MESSAGE, key=aes.generate_key())
    with pytest.raises(DecryptionError):
        aes.decrypt_text(token, key=aes.generate_key())


def test_password_token_cannot_be_opened_with_a_key():
    token = aes.encrypt_text(MESSAGE, password=PASSWORD)
    with pytest.raises(DecryptionError):
        aes.decrypt_text(token, key=aes.generate_key())


@pytest.mark.parametrize("index, part", [
    (0, "version"), (5, "salt"), (20, "nonce"), (TEXT_HEADER + 3, "ciphertext"), (-1, "tag"),
])
def test_flipping_one_byte_anywhere_is_detected(index, part):
    key = aes.generate_key()
    tampered = _flip_byte(aes.encrypt_text(MESSAGE, key=key), index)
    with pytest.raises(DecryptionError):
        aes.decrypt_text(tampered, key=key)


def test_flipping_one_byte_detected_with_password():
    token = aes.encrypt_text(MESSAGE, password=PASSWORD)
    with pytest.raises(DecryptionError, match="wrong key or data was modified"):
        aes.decrypt_text(_flip_byte(token, TEXT_HEADER), password=PASSWORD)


@pytest.mark.parametrize("bad_token", ["", "not base64 !!", base64.b64encode(b"\x01short").decode(), None])
def test_malformed_token_raises_decryption_error(bad_token):
    with pytest.raises(DecryptionError):
        aes.decrypt_text(bad_token, key=aes.generate_key())


def test_decryption_error_is_a_value_error():
    assert issubclass(DecryptionError, ValueError)


@pytest.mark.parametrize("kwargs", [{}, {"password": PASSWORD, "key": "a2V5"}])
def test_exactly_one_of_password_or_key(kwargs):
    with pytest.raises(ValueError):
        aes.encrypt_text(MESSAGE, **kwargs)
    with pytest.raises(ValueError):
        aes.decrypt_text("AAAA", **kwargs)


@pytest.mark.parametrize("bad_key", ["not base64 !!", base64.b64encode(b"too short").decode(), 12345])
def test_invalid_key_rejected(bad_key):
    with pytest.raises(ValueError):
        aes.encrypt_text(MESSAGE, key=bad_key)


def test_empty_password_rejected():
    with pytest.raises(ValueError):
        aes.encrypt_text(MESSAGE, password="")
    with pytest.raises(ValueError, match="empty"):
        aes.decrypt_text("garbage", password="")


# --- File encryption ---------------------------------------------------------

def test_file_round_trip_1mb_random_bytes():
    data = os.urandom(1024 * 1024)
    encrypted = aes.encrypt_file(data, PASSWORD)
    assert encrypted.startswith(b"PGAI")
    assert encrypted[4] == aes.VERSION
    assert len(encrypted) == FILE_HEADER + len(data) + aes.TAG_SIZE
    assert aes.decrypt_file(encrypted, PASSWORD) == data


def test_file_encryption_is_randomised():
    assert aes.encrypt_file(b"same file", PASSWORD) != aes.encrypt_file(b"same file", PASSWORD)


def test_file_wrong_password():
    encrypted = aes.encrypt_file(b"secret report", PASSWORD)
    with pytest.raises(DecryptionError, match="wrong key or data was modified"):
        aes.decrypt_file(encrypted, "wrong password")


def test_file_flipped_byte_detected():
    encrypted = bytearray(aes.encrypt_file(b"secret report", PASSWORD))
    encrypted[FILE_HEADER + 2] ^= 0x01
    with pytest.raises(DecryptionError):
        aes.decrypt_file(bytes(encrypted), PASSWORD)


def test_file_bad_magic_header_rejected():
    encrypted = aes.encrypt_file(b"secret report", PASSWORD)
    with pytest.raises(DecryptionError, match="PGAI"):
        aes.decrypt_file(b"XXXX" + encrypted[4:], PASSWORD)
    with pytest.raises(DecryptionError, match="PGAI"):
        aes.decrypt_file(b"%PDF-1.7 not encrypted at all", PASSWORD)


def test_file_too_short_rejected():
    with pytest.raises(DecryptionError):
        aes.decrypt_file(b"PGAI\x01" + b"\x00" * 10, PASSWORD)


def test_file_needs_password():
    with pytest.raises(ValueError):
        aes.encrypt_file(b"data", "")
    with pytest.raises(ValueError):
        aes.decrypt_file(b"PGAI", "")


# --- ECB demo ----------------------------------------------------------------

def test_ecb_demo_shows_repeated_blocks():
    result = aes.ecb_demo("YELLOW SUBMARINE", repeats=3)   # exactly 16 bytes
    assert result["insecure"] is True
    assert len(set(result["plaintext_blocks"])) == 1
    assert len(result["ecb_blocks"]) == 3
    assert len(set(result["ecb_blocks"])) == 1             # identical ciphertext blocks
    assert result["ecb_repeated_blocks"] == 2
    assert result["gcm_repeated_blocks"] == 0              # GCM hides the repetition
    assert "Educational — not secure" in result["security_note"]


def test_ecb_demo_multi_block_pattern():
    result = aes.ecb_demo("Transfer 500 PKR", repeats=2)
    result_long = aes.ecb_demo("Send 1000 PKR to account 42", repeats=3)   # 2 blocks after padding
    assert result["ecb_blocks"][0] == result["ecb_blocks"][1]
    blocks = result_long["ecb_blocks"]
    assert len(blocks) == 6
    assert blocks[0] == blocks[2] == blocks[4] and blocks[1] == blocks[3] == blocks[5]
    assert blocks[0] != blocks[1]
    assert result_long["ecb_repeated_blocks"] == 4


@pytest.mark.parametrize("text, repeats", [("", 3), ("hello", 1), ("hello", 9), ("hello", True), ("hello", 2.0)])
def test_ecb_demo_rejects_bad_input(text, repeats):
    with pytest.raises(ValueError):
        aes.ecb_demo(text, repeats=repeats)


# --- Rules R2 / R4 for the whole crypto package --------------------------------

def test_crypto_package_imports_no_random_web_or_database_modules():
    """R4: no `random` module (keys and nonces need os.urandom / secrets). R2: pure Python."""
    forbidden = {"random", "fastapi", "starlette", "sqlalchemy", "pydantic"}
    forbidden_app = {"app.database", "app.models", "app.routes", "app.services", "app.config"}
    crypto_dir = Path(aes.__file__).resolve().parents[1]
    files = list(crypto_dir.rglob("*.py"))
    assert any(p.name == "caesar.py" for p in files) and any(p.name == "aes.py" for p in files)
    offenders = []
    for path in files:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            else:
                continue
            for name in names:
                if name.split(".")[0] in forbidden or any(name.startswith(m) for m in forbidden_app):
                    offenders.append(f"{path.name}: {name}")
    assert offenders == []
