"""
AES-256-GCM symmetric encryption (Lab 04).

AES (the Advanced Encryption Standard) is a block cipher: it scrambles
16-byte blocks under a secret key. "Symmetric" means the SAME key encrypts
and decrypts. AES-256 uses a 256-bit (32-byte) key.

GCM (Galois/Counter Mode) is how the blocks are chained:
* Counter mode turns AES into a stream: a fresh random 12-byte NONCE
  ("number used once") makes every encryption different, even of the same
  text with the same key.
* Galois authentication adds a 16-byte TAG. If even one bit of the data, the
  nonce or the header is changed, the tag no longer matches and decryption
  refuses — so GCM gives confidentiality AND integrity.

Passwords are not keys: a key-derivation function (KDF) stretches a
password plus a random SALT into a 32-byte key. Scrypt is deliberately slow
and memory-hungry (n = 2^15, r = 8, p = 1 → 32 MB per guess) so guessing
passwords is expensive; PBKDF2-HMAC-SHA256 with 600 000 iterations is the
older, widely supported option.

Formats (everything after the version byte is random or encrypted):

    text token  Base64( version(1) ‖ salt(16) ‖ nonce(12) ‖ ciphertext ‖ tag(16) )
    file        "PGAI" ‖ version(1) ‖ salt(16) ‖ nonce(12) ‖ ciphertext ‖ tag(16)

The header (magic, version, salt, nonce) is passed to GCM as "associated
data", so it is authenticated too: changing any byte is detected.

Rule R3: all of this uses the ``cryptography`` library — nothing is
hand-rolled. Rule R4: keys, salts and nonces come from ``os.urandom``.
"""

import base64
import binascii
import os
from collections.abc import Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from app.crypto.utils import EDUCATIONAL_LABEL

VERSION = 1
KEY_SIZE = 32      # AES-256
SALT_SIZE = 16
NONCE_SIZE = 12    # the size GCM is designed for
TAG_SIZE = 16
BLOCK_SIZE = 16    # AES always works on 16-byte blocks
FILE_MAGIC = b"PGAI"

SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
PBKDF2_ITERATIONS = 600_000
KDFS = ("scrypt", "pbkdf2")

DECRYPTION_FAILED = "Decryption failed: wrong key or data was modified"
NOT_ENCRYPTED_DATA = (
    "Decryption failed: this is not PhishGuard AI encrypted data (it may be incomplete or corrupted)."
)
NOT_PGAI_FILE = "Decryption failed: not a PhishGuard AI encrypted file (missing the PGAI header)."
UNKNOWN_VERSION = "Decryption failed: unknown format version — the data may have been modified."

SECURITY_NOTE = (
    "AES-256-GCM with a fresh random nonce every time: secret AND tamper-evident — "
    "any change to the data is detected. Secure."
)
ECB_NOTE = (
    "ECB encrypts every block on its own, so equal plaintext blocks give equal ciphertext "
    f"blocks and patterns leak through (the famous 'ECB penguin'). {EDUCATIONAL_LABEL}."
)


class DecryptionError(ValueError):
    """Data could not be decrypted: wrong key or password, or it was modified or is not ours."""


# --- Keys --------------------------------------------------------------------

def generate_key() -> str:
    """Create a new random AES-256 key: 32 bytes from ``os.urandom``, Base64-encoded."""
    return base64.b64encode(os.urandom(KEY_SIZE)).decode("ascii")


def _check_password(password: str) -> bytes:
    """Return the password as UTF-8 bytes, or raise ValueError if it is empty or not text."""
    if not isinstance(password, str) or password == "":
        raise ValueError("Password cannot be empty.")
    return password.encode("utf-8")


def _decode_key(key: str | bytes) -> bytes:
    """Turn a Base64 key (or raw bytes) into exactly 32 key bytes."""
    if isinstance(key, (bytes, bytearray)):
        raw = bytes(key)
    elif isinstance(key, str):
        try:
            raw = base64.b64decode("".join(key.split()), validate=True)
        except (binascii.Error, ValueError):
            raise ValueError("Key must be Base64 text — use generate_key() to make one.") from None
    else:
        raise ValueError("Key must be Base64 text — use generate_key() to make one.")
    if len(raw) != KEY_SIZE:
        raise ValueError("Key must be exactly 32 bytes (256 bits) — use generate_key() to make one.")
    return raw


def _check_key_args(password: str | None, key: str | bytes | None) -> None:
    """Exactly one of password / key must be given."""
    if password is None and key is None:
        raise ValueError("Give a password or a key.")
    if password is not None and key is not None:
        raise ValueError("Give either a password or a key, not both.")


def derive_key(password: str, salt: bytes, kdf: str = "scrypt") -> bytes:
    """Stretch a password and a random salt into a 32-byte AES key.

    * ``"scrypt"`` (default): n = 2^15, r = 8, p = 1. Needs 32 MB of memory per
      guess, which makes large-scale password guessing on GPUs expensive.
    * ``"pbkdf2"``: PBKDF2-HMAC-SHA256 with 600 000 iterations.

    The salt makes the same password give a different key for every message,
    so pre-computed tables of password → key are useless.

    Raises:
        ValueError: for an empty password, a salt shorter than 16 bytes, or an unknown KDF.
    """
    password_bytes = _check_password(password)
    if not isinstance(salt, (bytes, bytearray)) or len(salt) < SALT_SIZE:
        raise ValueError("Salt must be at least 16 random bytes.")
    name = str(kdf).strip().lower()
    if name == "scrypt":
        return Scrypt(salt=bytes(salt), length=KEY_SIZE, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P).derive(password_bytes)
    if name == "pbkdf2":
        return PBKDF2HMAC(
            algorithm=hashes.SHA256(), length=KEY_SIZE, salt=bytes(salt), iterations=PBKDF2_ITERATIONS
        ).derive(password_bytes)
    raise ValueError(f"KDF must be one of: {', '.join(KDFS)}.")


# --- Shared sealing / opening ------------------------------------------------

def _seal(plaintext: bytes, key: bytes, salt: bytes, prefix: bytes = b"") -> bytes:
    """Encrypt with AES-256-GCM: return prefix ‖ version ‖ salt ‖ nonce ‖ ciphertext ‖ tag."""
    nonce = os.urandom(NONCE_SIZE)  # never reuse a nonce with the same key
    header = prefix + bytes([VERSION]) + salt + nonce
    # The header is "associated data": not encrypted, but covered by the tag.
    return header + AESGCM(key).encrypt(nonce, plaintext, header)


def _open(blob: bytes, key_for_salt: Callable[[bytes], bytes], prefix: bytes = b"") -> bytes:
    """Check the header, rebuild the key from the salt and decrypt; raise DecryptionError on any problem."""
    if not blob.startswith(prefix):
        raise DecryptionError(NOT_PGAI_FILE)
    header_size = len(prefix) + 1 + SALT_SIZE + NONCE_SIZE
    if len(blob) < header_size + TAG_SIZE:
        raise DecryptionError(NOT_ENCRYPTED_DATA)
    if blob[len(prefix)] != VERSION:
        raise DecryptionError(UNKNOWN_VERSION)

    salt_start = len(prefix) + 1
    salt = blob[salt_start:salt_start + SALT_SIZE]
    nonce = blob[salt_start + SALT_SIZE:header_size]
    header = blob[:header_size]
    try:
        return AESGCM(key_for_salt(salt)).decrypt(nonce, blob[header_size:], header)
    except InvalidTag:
        # The tag did not match: wrong key/password, or some byte was changed.
        raise DecryptionError(DECRYPTION_FAILED) from None


# --- Text --------------------------------------------------------------------

def encrypt_text(text: str, password: str | None = None, key: str | bytes | None = None) -> str:
    """Encrypt text with AES-256-GCM using EITHER a password OR a key.

    With a password, a fresh random salt is stored in the token and Scrypt
    derives the key. With a key (from :func:`generate_key`) the salt field is
    still filled with random bytes but not used. A fresh random nonce is used
    every call, so encrypting the same text twice gives different tokens.

    Returns Base64 of ``version(1) ‖ salt(16) ‖ nonce(12) ‖ ciphertext ‖ tag(16)``.

    Raises:
        ValueError: if not exactly one of password/key is given, or it is invalid.
    """
    _check_key_args(password, key)
    salt = os.urandom(SALT_SIZE)
    key_bytes = derive_key(password, salt) if password is not None else _decode_key(key)
    return base64.b64encode(_seal(text.encode("utf-8"), key_bytes, salt)).decode("ascii")


def decrypt_text(token: str, password: str | None = None, key: str | bytes | None = None) -> str:
    """Decrypt a token from :func:`encrypt_text` with the same password or key.

    Raises:
        ValueError: if not exactly one of password/key is given, or it is invalid.
        DecryptionError: "Decryption failed: wrong key or data was modified" if the
            tag does not match, or a similar message if the token is malformed.
    """
    _check_key_args(password, key)
    if password is not None:
        _check_password(password)
        key_bytes = None   # derived later, once the salt is read from the token
    else:
        key_bytes = _decode_key(key)

    if not isinstance(token, str):
        raise DecryptionError(NOT_ENCRYPTED_DATA)
    try:
        blob = base64.b64decode("".join(token.split()), validate=True)
    except (binascii.Error, ValueError):
        raise DecryptionError(NOT_ENCRYPTED_DATA) from None

    def key_for_salt(salt: bytes) -> bytes:
        return derive_key(password, salt) if password is not None else key_bytes

    plaintext = _open(blob, key_for_salt)
    try:
        return plaintext.decode("utf-8")
    except UnicodeDecodeError:
        raise DecryptionError("Decryption worked, but the result is not text — was this a file?") from None


# --- Files -------------------------------------------------------------------

def encrypt_file(data: bytes, password: str) -> bytes:
    """Encrypt file contents with a password.

    Returns ``"PGAI" ‖ version(1) ‖ salt(16) ‖ nonce(12) ‖ ciphertext ‖ tag(16)``.
    The "PGAI" magic bytes let decryption recognise our files immediately.

    Raises:
        ValueError: for an empty password or data that is not bytes.
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ValueError("File data must be bytes.")
    salt = os.urandom(SALT_SIZE)
    return _seal(bytes(data), derive_key(password, salt), salt, prefix=FILE_MAGIC)


def decrypt_file(data: bytes, password: str) -> bytes:
    """Decrypt file contents produced by :func:`encrypt_file`.

    Raises:
        ValueError: for an empty password.
        DecryptionError: if the PGAI header is missing, the data is too short or
            has an unknown version, or the password is wrong / the data was modified.
    """
    _check_password(password)
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise DecryptionError(NOT_PGAI_FILE)
    return _open(bytes(data), lambda salt: derive_key(password, salt), prefix=FILE_MAGIC)


# --- Teaching demo: why ECB is insecure ----------------------------------------

def _blocks(data: bytes) -> list[str]:
    """Split bytes into 16-byte blocks, as hex strings."""
    return [data[i:i + BLOCK_SIZE].hex() for i in range(0, len(data), BLOCK_SIZE)]


def ecb_demo(text: str, repeats: int = 3) -> dict:
    """Show why AES-ECB is insecure by encrypting repeated 16-byte blocks.

    The text (UTF-8) is padded with spaces to whole 16-byte blocks and repeated
    ``repeats`` times. The same plaintext is then encrypted with a random key in
    ECB mode — identical plaintext blocks give identical ciphertext blocks — and
    in GCM mode, where every block comes out different.

    Returns ``{"insecure": True, "block_size", "repeats", "plaintext_blocks",
    "ecb_blocks", "gcm_blocks", "ecb_repeated_blocks", "gcm_repeated_blocks",
    "security_note"}``; blocks are hex strings and ``*_repeated_blocks`` counts
    blocks equal to an earlier block. For teaching only — never use ECB.

    Raises:
        ValueError: for empty text or ``repeats`` outside 2–8.
    """
    if not isinstance(text, str) or text == "":
        raise ValueError("Enter some text for the ECB demo.")
    if isinstance(repeats, bool) or not isinstance(repeats, int) or not 2 <= repeats <= 8:
        raise ValueError("Repeats must be a whole number from 2 to 8.")

    unit = text.encode("utf-8")
    unit += b" " * (-len(unit) % BLOCK_SIZE)   # pad with spaces to whole blocks
    plaintext = unit * repeats
    key = os.urandom(KEY_SIZE)

    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    ecb = encryptor.update(plaintext) + encryptor.finalize()
    gcm = AESGCM(key).encrypt(os.urandom(NONCE_SIZE), plaintext, None)[:-TAG_SIZE]

    ecb_blocks, gcm_blocks = _blocks(ecb), _blocks(gcm)
    return {
        "insecure": True,
        "block_size": BLOCK_SIZE,
        "repeats": repeats,
        "plaintext_blocks": _blocks(plaintext),
        "ecb_blocks": ecb_blocks,
        "gcm_blocks": gcm_blocks,
        "ecb_repeated_blocks": len(ecb_blocks) - len(set(ecb_blocks)),
        "gcm_repeated_blocks": len(gcm_blocks) - len(set(gcm_blocks)),
        "security_note": ECB_NOTE,
    }
