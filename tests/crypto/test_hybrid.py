"""Tests for hybrid RSA-OAEP + AES-256-GCM encryption (Lab 11)."""

import base64
import json

import pytest

from app.crypto.modern import hybrid, rsa
from app.crypto.modern.aes import DecryptionError

LONG_TEXT = ("Hybrid encryption wraps a fresh AES key with RSA. " * 100)[:5000]


@pytest.fixture(scope="module")
def keys():
    return rsa.generate_keypair(2048)


@pytest.fixture(scope="module")
def other_keys():
    return rsa.generate_keypair(2048)


def _tamper(package: dict, field: str) -> dict:
    raw = bytearray(base64.b64decode(package[field]))
    raw[0] ^= 0x01
    return {**package, field: base64.b64encode(bytes(raw)).decode()}


def test_round_trip_5000_char_text(keys):
    assert len(LONG_TEXT) == 5000
    package = hybrid.encrypt(LONG_TEXT, keys["public_pem"])
    assert hybrid.decrypt(package, keys["private_pem"]) == LONG_TEXT


def test_text_too_long_for_rsa_alone_works_with_hybrid(keys):
    text = "x" * 1000
    with pytest.raises(ValueError):
        rsa.encrypt(text, keys["public_pem"])
    assert hybrid.decrypt(hybrid.encrypt(text, keys["public_pem"]), keys["private_pem"]) == text


@pytest.mark.parametrize("text", ["", "سلام دنیا 🔐", "Short message"])
def test_round_trip_other_texts(keys, text):
    assert hybrid.decrypt(hybrid.encrypt(text, keys["public_pem"]), keys["private_pem"]) == text


def test_package_layout(keys):
    package = hybrid.encrypt("Hello", keys["public_pem"])
    assert set(package) == {"wrapped_key", "nonce", "ciphertext"}
    assert len(base64.b64decode(package["wrapped_key"])) == 256    # RSA-2048 output
    assert len(base64.b64decode(package["nonce"])) == 12
    assert len(base64.b64decode(package["ciphertext"])) == 5 + 16  # text + GCM tag
    json.dumps(package)   # plain JSON


def test_package_as_json_text(keys):
    package_json = json.dumps(hybrid.encrypt("Hello", keys["public_pem"]))
    assert hybrid.decrypt(package_json, keys["private_pem"]) == "Hello"


def test_every_package_is_different(keys):
    first, second = hybrid.encrypt("Hello", keys["public_pem"]), hybrid.encrypt("Hello", keys["public_pem"])
    assert all(first[field] != second[field] for field in hybrid.PACKAGE_FIELDS)


def test_wrong_private_key_fails(keys, other_keys):
    package = hybrid.encrypt(LONG_TEXT, keys["public_pem"])
    with pytest.raises(DecryptionError, match="wrong key or data was modified"):
        hybrid.decrypt(package, other_keys["private_pem"])


@pytest.mark.parametrize("field", hybrid.PACKAGE_FIELDS)
def test_tampering_with_any_field_is_detected(keys, field):
    package = hybrid.encrypt("Transfer 100 PKR", keys["public_pem"])
    with pytest.raises(DecryptionError):
        hybrid.decrypt(_tamper(package, field), keys["private_pem"])


def test_protected_private_key(keys):
    protected = rsa.generate_keypair(2048, password="vault-pass")
    package = hybrid.encrypt("Hello", protected["public_pem"])
    assert hybrid.decrypt(package, protected["private_pem"], password="vault-pass") == "Hello"
    with pytest.raises(ValueError):
        hybrid.decrypt(package, protected["private_pem"], password="wrong")


@pytest.mark.parametrize("bad_package", [
    "not json",
    "[1, 2, 3]",
    {"wrapped_key": "AAAA", "nonce": "AAAA"},   # missing ciphertext
    None,
])
def test_malformed_package_rejected(keys, bad_package):
    with pytest.raises(ValueError):
        hybrid.decrypt(bad_package, keys["private_pem"])


def test_bad_base64_field_rejected(keys):
    package = {**hybrid.encrypt("Hello", keys["public_pem"]), "nonce": "not base64 !!"}
    with pytest.raises(DecryptionError, match="nonce"):
        hybrid.decrypt(package, keys["private_pem"])


def test_wrong_nonce_length_rejected(keys):
    package = {**hybrid.encrypt("Hello", keys["public_pem"]), "nonce": base64.b64encode(b"short").decode()}
    with pytest.raises(DecryptionError):
        hybrid.decrypt(package, keys["private_pem"])


def test_invalid_public_key_rejected():
    with pytest.raises(ValueError):
        hybrid.encrypt("Hello", "not a key")
