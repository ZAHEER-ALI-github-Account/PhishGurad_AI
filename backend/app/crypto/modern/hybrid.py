"""
Hybrid encryption (Lab 11) — RSA + AES together, the way TLS and PGP work.

RSA can only encrypt a few hundred bytes and is slow; AES is fast and has no
size limit but needs both sides to share a secret key. Hybrid encryption
uses each for what it is good at:

    1. Make a fresh random AES-256 key (the one-time "session key").
    2. Encrypt the message with AES-256-GCM under that key.
    3. Encrypt ("wrap") the 32-byte session key with the recipient's RSA
       public key (RSA-OAEP-SHA256).
    4. Send the package {wrapped_key, nonce, ciphertext}.

Only the holder of the RSA private key can unwrap the session key, and only
the session key can decrypt the message.

Note: anyone can encrypt to a public key, so hybrid encryption proves nothing
about who SENT the message — sign it as well (``signatures.py``) for that.

Rule R3: uses the ``cryptography`` library; rule R4: keys and nonces come
from ``os.urandom``.
"""

import base64
import binascii
import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.crypto.modern.aes import KEY_SIZE, NONCE_SIZE, DecryptionError
from app.crypto.modern.rsa import DECRYPTION_FAILED, load_rsa_private_key, load_rsa_public_key, oaep

PACKAGE_FIELDS = ("wrapped_key", "nonce", "ciphertext")

SECURITY_NOTE = (
    "RSA-OAEP protects only the 32-byte AES key; AES-256-GCM protects the message and "
    "detects any change. This is how TLS and PGP work. Secure."
)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def encrypt(text: str, public_pem: str | bytes) -> dict:
    """Encrypt text of any length for the owner of ``public_pem``.

    Returns the package ``{"wrapped_key", "nonce", "ciphertext"}`` with every
    value in Base64. It is plain JSON, so it can be sent or stored as-is.

    Raises:
        ValueError: if ``public_pem`` is not a valid RSA public key.
    """
    public_key = load_rsa_public_key(public_pem)
    session_key = os.urandom(KEY_SIZE)   # fresh for every message
    nonce = os.urandom(NONCE_SIZE)
    ciphertext = AESGCM(session_key).encrypt(nonce, text.encode("utf-8"), None)
    wrapped_key = public_key.encrypt(session_key, oaep())
    return {"wrapped_key": _b64(wrapped_key), "nonce": _b64(nonce), "ciphertext": _b64(ciphertext)}


def _parse_package(package: dict | str) -> dict[str, bytes]:
    """Accept the package as a dict or JSON text and Base64-decode its three fields."""
    if isinstance(package, str):
        try:
            package = json.loads(package)
        except json.JSONDecodeError:
            package = None
    if not isinstance(package, dict) or any(field not in package for field in PACKAGE_FIELDS):
        raise ValueError("The hybrid package must be JSON with wrapped_key, nonce and ciphertext.")

    fields = {}
    for field in PACKAGE_FIELDS:
        value = package[field]
        try:
            if not isinstance(value, str):
                raise ValueError
            fields[field] = base64.b64decode("".join(value.split()), validate=True)
        except (binascii.Error, ValueError):
            raise DecryptionError(f"Decryption failed: {field} is not valid Base64.") from None
    return fields


def decrypt(package: dict | str, private_pem: str | bytes, password: str | None = None) -> str:
    """Decrypt a package from :func:`encrypt` with the matching RSA private key.

    Reverses the steps: unwrap the AES session key with RSA-OAEP, then decrypt
    and check the message with AES-256-GCM.

    Raises:
        ValueError: for an invalid private key or key password, or a package
            missing one of its three fields.
        DecryptionError: "Decryption failed: wrong key or data was modified" for a
            wrong private key or any change to the package.
    """
    fields = _parse_package(package)
    private_key = load_rsa_private_key(private_pem, password)

    try:
        session_key = private_key.decrypt(fields["wrapped_key"], oaep())
    except ValueError:
        # OAEP check failed: this private key does not match, or wrapped_key was changed.
        raise DecryptionError(DECRYPTION_FAILED) from None
    if len(session_key) != KEY_SIZE or len(fields["nonce"]) != NONCE_SIZE:
        raise DecryptionError(DECRYPTION_FAILED)

    try:
        plaintext = AESGCM(session_key).decrypt(fields["nonce"], fields["ciphertext"], None)
    except InvalidTag:
        raise DecryptionError(DECRYPTION_FAILED) from None
    try:
        return plaintext.decode("utf-8")
    except UnicodeDecodeError:
        raise DecryptionError("Decryption worked, but the result is not text.") from None
