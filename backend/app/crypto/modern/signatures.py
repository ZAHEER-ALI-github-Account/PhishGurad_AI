"""
Digital signatures (Lab 11) — Ed25519 and RSA-PSS.

A digital signature is the reverse of encryption's key roles: the PRIVATE
key creates the signature and anyone with the PUBLIC key can check it.

    sign:    signature = Sign(private_key, message)
    verify:  Verify(public_key, message, signature) → valid / invalid

A valid signature proves three things:
* integrity        — the message has not changed by a single bit;
* authenticity     — it was signed by whoever holds the private key;
* non-repudiation  — the signer cannot later deny signing it
  (unlike an HMAC, where both sides share the same key).

Two algorithms:
* Ed25519 — modern elliptic-curve signatures: small 32-byte keys, 64-byte
  signatures, very fast, and deterministic (same message → same signature).
* RSA-PSS — RSA signatures with the PSS padding (SHA-256, MGF1-SHA256 and the
  maximum salt length); the random salt makes every signature different.

Rule R3: uses the ``cryptography`` library — nothing is hand-rolled.
"""

import base64
import binascii

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric import rsa as asym_rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from app.crypto.modern.rsa import ALLOWED_BITS, PUBLIC_EXPONENT, export_keypair, load_private_key, load_public_key

ALGORITHMS = ("ed25519", "rsa-pss")

SECURITY_NOTE = (
    "Only the private key can create this signature; anyone with the public key can check "
    "it. Changing even one character of the message makes verification fail."
)


def _normalize_algorithm(algorithm: str) -> str:
    name = str(algorithm).strip().lower().replace("_", "-")
    if name not in ALGORITHMS:
        raise ValueError(f"Signature algorithm must be one of: {', '.join(ALGORITHMS)}.")
    return name


def _pss() -> padding.PSS:
    """RSA-PSS padding: MGF1 with SHA-256 and the largest possible random salt."""
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


def _message_bytes(message: str | bytes) -> bytes:
    """Text is signed as its UTF-8 bytes; bytes are signed as they are."""
    if isinstance(message, str):
        return message.encode("utf-8")
    if isinstance(message, (bytes, bytearray)):
        return bytes(message)
    raise TypeError("Message must be text or bytes.")


def generate_signing_keypair(algorithm: str = "ed25519", password: str | None = None,
                             bits: int = 2048) -> dict:
    """Generate a signing key pair as PEM text.

    ``algorithm`` is "ed25519" (default) or "rsa-pss"; ``bits`` (2048 or 3072)
    applies to RSA only. With a password the private key PEM is encrypted.

    Returns ``{"algorithm", "public_pem", "private_pem", "encrypted"}``.

    Raises:
        ValueError: for an unknown algorithm, bad RSA size or empty password.
    """
    name = _normalize_algorithm(algorithm)
    if name == "ed25519":
        private_key = Ed25519PrivateKey.generate()
    else:
        if isinstance(bits, bool) or bits not in ALLOWED_BITS:
            raise ValueError("RSA key size must be 2048 or 3072 bits.")
        private_key = asym_rsa.generate_private_key(public_exponent=PUBLIC_EXPONENT, key_size=bits)
    return {"algorithm": name, **export_keypair(private_key, password)}


def sign(message: str | bytes, private_pem: str | bytes, password: str | None = None) -> str:
    """Sign a message with an Ed25519 or RSA private key; returns the signature in Base64.

    The algorithm follows the key: Ed25519 keys sign with Ed25519, RSA keys with
    RSA-PSS (SHA-256).

    Raises:
        ValueError: for an invalid private key or key password, or another kind of key.
    """
    private_key = load_private_key(private_pem, password)
    data = _message_bytes(message)
    if isinstance(private_key, Ed25519PrivateKey):
        signature = private_key.sign(data)
    elif isinstance(private_key, asym_rsa.RSAPrivateKey):
        signature = private_key.sign(data, _pss(), hashes.SHA256())
    else:
        raise ValueError("Signing needs an Ed25519 or RSA private key.")
    return base64.b64encode(signature).decode("ascii")


def verify(message: str | bytes, signature: str, public_pem: str | bytes) -> bool:
    """Check a signature. Returns True if valid, False otherwise — never raises for a bad signature.

    False means: the message was changed, the signature was changed or is
    malformed, or it was made with a different private key.

    Raises:
        ValueError: only if ``public_pem`` is not a usable Ed25519 or RSA public key.
    """
    public_key = load_public_key(public_pem)
    if not isinstance(public_key, (Ed25519PublicKey, asym_rsa.RSAPublicKey)):
        raise ValueError("Verifying needs an Ed25519 or RSA public key.")
    data = _message_bytes(message)

    if not isinstance(signature, str):
        return False
    try:
        signature_bytes = base64.b64decode("".join(signature.split()), validate=True)
    except (binascii.Error, ValueError):
        return False

    try:
        if isinstance(public_key, Ed25519PublicKey):
            public_key.verify(signature_bytes, data)
        else:
            public_key.verify(signature_bytes, data, _pss(), hashes.SHA256())
    except (InvalidSignature, ValueError):
        return False
    return True
