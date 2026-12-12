"""Tests for Ed25519 and RSA-PSS digital signatures (Lab 11)."""

import base64

import pytest

from app.crypto.modern import rsa, signatures

MESSAGE = "I, Ali, approve the Q4 security budget of 500,000 PKR."
ALGORITHMS = ["ed25519", "rsa-pss"]


@pytest.fixture(scope="module")
def keypairs():
    """Two key pairs per algorithm: the signer's and someone else's."""
    return {
        name: (signatures.generate_signing_keypair(name), signatures.generate_signing_keypair(name))
        for name in ALGORITHMS
    }


def _tamper_signature(signature: str) -> str:
    raw = bytearray(base64.b64decode(signature))
    raw[5] ^= 0x01
    return base64.b64encode(bytes(raw)).decode()


# --- The required checks, for both algorithms --------------------------------

@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_valid_signature_verifies(keypairs, algorithm):
    keys, _ = keypairs[algorithm]
    signature = signatures.sign(MESSAGE, keys["private_pem"])
    assert signatures.verify(MESSAGE, signature, keys["public_pem"]) is True


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_changing_one_character_fails(keypairs, algorithm):
    keys, _ = keypairs[algorithm]
    signature = signatures.sign(MESSAGE, keys["private_pem"])
    tampered = MESSAGE.replace("500,000", "900,000")
    assert tampered != MESSAGE
    assert signatures.verify(tampered, signature, keys["public_pem"]) is False


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_wrong_public_key_fails(keypairs, algorithm):
    keys, other = keypairs[algorithm]
    signature = signatures.sign(MESSAGE, keys["private_pem"])
    assert signatures.verify(MESSAGE, signature, other["public_pem"]) is False


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_tampered_signature_fails(keypairs, algorithm):
    keys, _ = keypairs[algorithm]
    signature = signatures.sign(MESSAGE, keys["private_pem"])
    assert signatures.verify(MESSAGE, _tamper_signature(signature), keys["public_pem"]) is False


@pytest.mark.parametrize("algorithm", ALGORITHMS)
@pytest.mark.parametrize("bad_signature", ["", "not base64 !!", "AAAA", None, 42])
def test_malformed_signature_returns_false_never_raises(keypairs, algorithm, bad_signature):
    keys, _ = keypairs[algorithm]
    assert signatures.verify(MESSAGE, bad_signature, keys["public_pem"]) is False


# --- Details per algorithm ---------------------------------------------------

def test_ed25519_signatures_are_64_bytes_and_deterministic(keypairs):
    keys, _ = keypairs["ed25519"]
    first = signatures.sign(MESSAGE, keys["private_pem"])
    assert len(base64.b64decode(first)) == 64
    assert signatures.sign(MESSAGE, keys["private_pem"]) == first


def test_rsa_pss_signatures_are_randomised(keypairs):
    keys, _ = keypairs["rsa-pss"]
    first = signatures.sign(MESSAGE, keys["private_pem"])
    second = signatures.sign(MESSAGE, keys["private_pem"])
    assert len(base64.b64decode(first)) == 256    # RSA-2048
    assert first != second                         # random PSS salt
    assert signatures.verify(MESSAGE, first, keys["public_pem"])
    assert signatures.verify(MESSAGE, second, keys["public_pem"])


def test_signature_from_one_algorithm_fails_with_the_other(keypairs):
    ed_keys, _ = keypairs["ed25519"]
    rsa_keys, _ = keypairs["rsa-pss"]
    ed_signature = signatures.sign(MESSAGE, ed_keys["private_pem"])
    rsa_signature = signatures.sign(MESSAGE, rsa_keys["private_pem"])
    assert signatures.verify(MESSAGE, ed_signature, rsa_keys["public_pem"]) is False
    assert signatures.verify(MESSAGE, rsa_signature, ed_keys["public_pem"]) is False


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_bytes_and_text_messages(keypairs, algorithm):
    keys, _ = keypairs[algorithm]
    signature = signatures.sign(MESSAGE.encode("utf-8"), keys["private_pem"])
    assert signatures.verify(MESSAGE, signature, keys["public_pem"]) is True
    assert signatures.verify(b"\x00\xffbinary", signatures.sign(b"\x00\xffbinary", keys["private_pem"]),
                             keys["public_pem"]) is True


def test_keypair_output(keypairs):
    for algorithm in ALGORITHMS:
        keys, _ = keypairs[algorithm]
        assert keys["algorithm"] == algorithm
        assert keys["public_pem"].startswith("-----BEGIN PUBLIC KEY-----")
        assert keys["private_pem"].startswith("-----BEGIN PRIVATE KEY-----")


def test_algorithm_name_variants():
    assert signatures.generate_signing_keypair("RSA_PSS")["algorithm"] == "rsa-pss"
    assert signatures.generate_signing_keypair(" Ed25519 ")["algorithm"] == "ed25519"


@pytest.mark.parametrize("bad", ["dsa", "ecdsa", ""])
def test_unknown_algorithm_rejected(bad):
    with pytest.raises(ValueError):
        signatures.generate_signing_keypair(bad)


def test_rsa_pss_3072_and_bad_size():
    keys = signatures.generate_signing_keypair("rsa-pss", bits=3072)
    signature = signatures.sign(MESSAGE, keys["private_pem"])
    assert len(base64.b64decode(signature)) == 384
    assert signatures.verify(MESSAGE, signature, keys["public_pem"]) is True
    with pytest.raises(ValueError):
        signatures.generate_signing_keypair("rsa-pss", bits=1024)


def test_password_protected_signing_key():
    keys = signatures.generate_signing_keypair("ed25519", password="sign-pass")
    assert keys["private_pem"].startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----")
    signature = signatures.sign(MESSAGE, keys["private_pem"], password="sign-pass")
    assert signatures.verify(MESSAGE, signature, keys["public_pem"]) is True
    with pytest.raises(ValueError):
        signatures.sign(MESSAGE, keys["private_pem"], password="wrong")


def test_rsa_encryption_keys_can_also_sign():
    keys = rsa.generate_keypair(2048)
    signature = signatures.sign(MESSAGE, keys["private_pem"])
    assert signatures.verify(MESSAGE, signature, keys["public_pem"]) is True


def test_sign_with_public_key_rejected(keypairs):
    keys, _ = keypairs["ed25519"]
    with pytest.raises(ValueError):
        signatures.sign(MESSAGE, keys["public_pem"])


def test_verify_with_invalid_public_key_raises_value_error():
    # A broken KEY is an input error (not an invalid signature), so it is reported.
    with pytest.raises(ValueError):
        signatures.verify(MESSAGE, "AAAA", "not a key")
