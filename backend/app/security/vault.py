"""
Encryption of private keys saved in the key vault.

A private key is encrypted with AES-256-GCM under PG_MASTER_KEY before it
touches the database, so a stolen database file reveals no private keys.
The owner's user id is passed as GCM "associated data": the ciphertext only
decrypts for that user, so copying one user's row to another account fails.

Stored format: Base64( nonce(12) ‖ ciphertext ‖ tag(16) ).
"""

import base64
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.config import GENERATE_MASTER_KEY, settings

NONCE_SIZE = 12


class VaultUnavailable(Exception):
    """PG_MASTER_KEY is missing or invalid, so private keys cannot be stored or read."""


def _master_key() -> bytes:
    key = settings.master_key_bytes
    if key is None:
        raise VaultUnavailable(
            "The key vault cannot store private keys: set PG_MASTER_KEY in backend/.env to the "
            f"Base64 of 32 random bytes ({GENERATE_MASTER_KEY})."
        )
    return key


def _associated_data(user_id: int) -> bytes:
    return f"phishguard-vault:v1:user:{user_id}".encode("ascii")


def encrypt_private_key(private_pem: str, user_id: int) -> str:
    """Encrypt a private-key PEM for storage; returns Base64 text."""
    nonce = os.urandom(NONCE_SIZE)
    ciphertext = AESGCM(_master_key()).encrypt(nonce, private_pem.encode("utf-8"), _associated_data(user_id))
    return base64.b64encode(nonce + ciphertext).decode("ascii")


def decrypt_private_key(stored: str, user_id: int) -> str:
    """Decrypt a stored private key for its owner.

    Raises:
        VaultUnavailable: if PG_MASTER_KEY is not set.
        ValueError: if the data was modified or belongs to another user.
    """
    raw = base64.b64decode(stored)
    try:
        plaintext = AESGCM(_master_key()).decrypt(raw[:NONCE_SIZE], raw[NONCE_SIZE:], _associated_data(user_id))
    except InvalidTag:
        raise ValueError("The stored key could not be decrypted (wrong master key or modified data).") from None
    return plaintext.decode("utf-8")
