"""Tests for RSA-OAEP encryption, PEM key handling and textbook RSA (Lab 11)."""

import base64

import pytest
from cryptography.hazmat.primitives import serialization

from app.crypto.modern import rsa, signatures
from app.crypto.modern.aes import DecryptionError

MESSAGE = "Exam paper key: PG-2026 ✅"


@pytest.fixture(scope="module")
def keys_2048():
    return rsa.generate_keypair(2048)


@pytest.fixture(scope="module")
def other_keys_2048():
    return rsa.generate_keypair(2048)


@pytest.fixture(scope="module")
def keys_3072():
    return rsa.generate_keypair(3072)


@pytest.fixture(scope="module")
def protected_keys():
    return rsa.generate_keypair(2048, password="vault-pass")


# --- Key generation and PEM formats ------------------------------------------

def test_keypair_pem_formats(keys_2048):
    assert keys_2048["bits"] == 2048
    assert keys_2048["public_pem"].startswith("-----BEGIN PUBLIC KEY-----")      # SubjectPublicKeyInfo
    assert keys_2048["private_pem"].startswith("-----BEGIN PRIVATE KEY-----")    # PKCS#8
    assert keys_2048["encrypted"] is False


@pytest.mark.parametrize("fixture, bits", [("keys_2048", 2048), ("keys_3072", 3072)])
def test_key_sizes(request, fixture, bits):
    keys = request.getfixturevalue(fixture)
    public_key = serialization.load_pem_public_key(keys["public_pem"].encode())
    assert public_key.key_size == bits
    assert public_key.public_numbers().e == 65537


def test_password_protected_private_key(protected_keys):
    assert protected_keys["private_pem"].startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----")
    assert protected_keys["encrypted"] is True


@pytest.mark.parametrize("bits", [1024, 4096, "2048", True])
def test_invalid_key_size_rejected(bits):
    with pytest.raises(ValueError):
        rsa.generate_keypair(bits)


def test_empty_key_password_rejected():
    with pytest.raises(ValueError):
        rsa.generate_keypair(2048, password="")


# --- RSA-OAEP round trips ----------------------------------------------------

@pytest.mark.parametrize("fixture", ["keys_2048", "keys_3072"])
@pytest.mark.parametrize("text", [MESSAGE, "", "سلام 🔐"])
def test_round_trip_both_key_sizes(request, fixture, text):
    keys = request.getfixturevalue(fixture)
    token = rsa.encrypt(text, keys["public_pem"])
    assert rsa.decrypt(token, keys["private_pem"]) == text


@pytest.mark.parametrize("fixture, bits", [("keys_2048", 2048), ("keys_3072", 3072)])
def test_ciphertext_is_as_long_as_the_key(request, fixture, bits):
    keys = request.getfixturevalue(fixture)
    assert len(base64.b64decode(rsa.encrypt("hi", keys["public_pem"]))) == bits // 8


def test_oaep_is_randomised(keys_2048):
    assert rsa.encrypt(MESSAGE, keys_2048["public_pem"]) != rsa.encrypt(MESSAGE, keys_2048["public_pem"])


def test_max_plaintext_sizes():
    assert rsa.max_plaintext_bytes(2048) == 190
    assert rsa.max_plaintext_bytes(3072) == 318


@pytest.mark.parametrize("fixture, limit", [("keys_2048", 190), ("keys_3072", 318)])
def test_text_at_the_limit_fits_and_one_byte_more_is_rejected(request, fixture, limit):
    keys = request.getfixturevalue(fixture)
    assert rsa.decrypt(rsa.encrypt("a" * limit, keys["public_pem"]), keys["private_pem"]) == "a" * limit
    with pytest.raises(ValueError, match="Hybrid"):
        rsa.encrypt("a" * (limit + 1), keys["public_pem"])


def test_limit_counts_utf8_bytes_not_characters(keys_2048):
    # Each Urdu letter is 2 bytes, so 96 letters = 192 bytes > 190.
    with pytest.raises(ValueError, match="Hybrid"):
        rsa.encrypt("س" * 96, keys_2048["public_pem"])


def test_wrong_private_key_fails(keys_2048, other_keys_2048):
    token = rsa.encrypt(MESSAGE, keys_2048["public_pem"])
    with pytest.raises(DecryptionError, match="wrong key or data was modified"):
        rsa.decrypt(token, other_keys_2048["private_pem"])


def test_modified_ciphertext_fails(keys_2048):
    raw = bytearray(base64.b64decode(rsa.encrypt(MESSAGE, keys_2048["public_pem"])))
    raw[10] ^= 0x01
    with pytest.raises(DecryptionError):
        rsa.decrypt(base64.b64encode(bytes(raw)).decode(), keys_2048["private_pem"])


@pytest.mark.parametrize("bad_token", ["not base64 !!", "", "AAAA"])
def test_malformed_ciphertext_fails(keys_2048, bad_token):
    with pytest.raises(DecryptionError):
        rsa.decrypt(bad_token, keys_2048["private_pem"])


# --- Password-protected private keys -----------------------------------------

def test_protected_key_round_trip(protected_keys):
    token = rsa.encrypt(MESSAGE, protected_keys["public_pem"])
    assert rsa.decrypt(token, protected_keys["private_pem"], password="vault-pass") == MESSAGE


def test_protected_key_wrong_password(protected_keys):
    token = rsa.encrypt(MESSAGE, protected_keys["public_pem"])
    with pytest.raises(ValueError, match="Wrong password"):
        rsa.decrypt(token, protected_keys["private_pem"], password="nope")


def test_protected_key_missing_password(protected_keys):
    token = rsa.encrypt(MESSAGE, protected_keys["public_pem"])
    with pytest.raises(ValueError, match="password-protected"):
        rsa.decrypt(token, protected_keys["private_pem"])


def test_password_given_for_unprotected_key(keys_2048):
    token = rsa.encrypt(MESSAGE, keys_2048["public_pem"])
    with pytest.raises(ValueError, match="not password-protected"):
        rsa.decrypt(token, keys_2048["private_pem"], password="extra")


# --- Invalid keys ------------------------------------------------------------

@pytest.mark.parametrize("bad_pem", ["", "hello", "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"])
def test_invalid_public_key_rejected(bad_pem):
    with pytest.raises(ValueError, match="public key"):
        rsa.encrypt(MESSAGE, bad_pem)


def test_private_pem_is_not_a_public_key(keys_2048):
    with pytest.raises(ValueError):
        rsa.encrypt(MESSAGE, keys_2048["private_pem"])


def test_invalid_private_key_rejected(keys_2048):
    token = rsa.encrypt(MESSAGE, keys_2048["public_pem"])
    with pytest.raises(ValueError):
        rsa.decrypt(token, "not a key")
    with pytest.raises(ValueError):
        rsa.decrypt(token, keys_2048["public_pem"])


def test_ed25519_key_is_not_an_rsa_key():
    ed = signatures.generate_signing_keypair("ed25519")
    with pytest.raises(ValueError, match="not an RSA public key"):
        rsa.encrypt(MESSAGE, ed["public_pem"])
    with pytest.raises(ValueError, match="not an RSA private key"):
        rsa.decrypt("AAAA", ed["private_pem"])


# --- Textbook RSA ------------------------------------------------------------

def test_textbook_vector():
    result = rsa.textbook(p=61, q=53, e=17, m=65)
    assert result["n"] == 3233
    assert result["phi"] == 3120
    assert result["d"] == 2753
    assert result["c"] == 2790
    assert result["decrypted"] == 65
    assert result["public_key"] == {"e": 17, "n": 3233}
    assert result["private_key"] == {"d": 2753, "n": 3233}
    assert result["insecure"] is True
    assert "Educational — not secure" in result["security_note"]


def test_textbook_steps():
    steps = rsa.textbook(p=61, q=53, e=17, m=65)["steps"]
    for s in steps:
        assert set(s) == {"title", "detail", "data"}
    details = " ".join(s["detail"] for s in steps)
    assert "61 × 53 = 3233" in details
    assert "60 × 52 = 3120" in details
    assert "17 × 2753 = 46801 = 15 × 3120 + 1" in details
    assert "65^17 mod 3233 = 2790" in details
    assert "2790^2753 mod 3233 = 65" in details
    assert "Educational — not secure" in steps[-1]["detail"]


def test_textbook_second_vector():
    result = rsa.textbook(p=3, q=11, e=3, m=4)
    assert (result["n"], result["phi"], result["d"], result["c"], result["decrypted"]) == (33, 20, 7, 31, 4)


def test_textbook_is_deterministic():
    # No padding: the same message always gives the same ciphertext — one reason it is insecure.
    assert rsa.textbook(61, 53, 17, 65)["c"] == rsa.textbook(61, 53, 17, 65)["c"]


@pytest.mark.parametrize("p, q, e, m, message", [
    (60, 53, 17, 65, "not a prime"),
    (61, 51, 17, 65, "not a prime"),
    (61, 61, 17, 65, "different primes"),
    (61, 53, 4, 65, "Try e = 7"),         # gcd(4, 3120) = 4
    (61, 53, 1, 65, "between 1"),
    (61, 53, 3120, 65, "between 1"),
    (61, 53, 17, 3233, "from 0 to n − 1"),
    (61, 53, 17, -1, "from 0 to n − 1"),
    (2, 3, 3, 1, "too small"),
    (61.0, 53, 17, 65, "whole number"),
    (61, 53, True, 65, "whole number"),
    (1_000_000_007, 53, 17, 65, "too big"),
])
def test_textbook_invalid_input(p, q, e, m, message):
    with pytest.raises(ValueError, match=message):
        rsa.textbook(p, q, e, m)


@pytest.mark.parametrize("n, prime", [(0, False), (1, False), (2, True), (3, True), (4, False),
                                      (61, True), (3233, False), (7919, True), (1_000_003, True)])
def test_is_prime(n, prime):
    assert rsa.is_prime(n) is prime
