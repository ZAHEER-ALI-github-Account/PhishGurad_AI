"""
Hashing and integrity (Labs 04, 09, 11).

A cryptographic hash function turns any amount of data into a short,
fixed-size fingerprint called a digest:

* the same input always gives the same digest;
* a tiny change to the input changes about half of the digest's bits
  (the avalanche effect);
* it is one-way — the input cannot be worked out from the digest;
* finding two inputs with the same digest (a collision) should be infeasible.

So a hash proves INTEGRITY: if a file's digest still matches the published
one, the file has not been changed. An HMAC mixes in a secret key, so it also
proves the message came from someone who knows that key (authenticity).

Fast hashes like these must NOT be used to store passwords — that needs a
slow, salted hash such as Argon2 or bcrypt (Lab 03).

Uses Python's hashlib and hmac modules (standard library, backed by
OpenSSL) — nothing here is hand-rolled.
"""

import hashlib
import hmac
from typing import BinaryIO

from app.crypto.utils import EDUCATIONAL_LABEL

#: Files are read in 64 KB pieces, so even huge files never fill the memory.
CHUNK_SIZE = 64 * 1024

#: Supported algorithms. MD5 and SHA-1 are kept only to show why they are broken.
ALGORITHMS: dict[str, dict] = {
    "md5": {
        "name": "MD5",
        "bits": 128,
        "broken": True,
        "note": "MD5 is broken: collisions can be created in seconds on a laptop.",
    },
    "sha1": {
        "name": "SHA-1",
        "bits": 160,
        "broken": True,
        "note": "SHA-1 is broken: practical collisions exist (SHAttered, 2017).",
    },
    "sha256": {
        "name": "SHA-256",
        "bits": 256,
        "broken": False,
        "note": "SHA-2 family — the standard choice for integrity checks.",
    },
    "sha512": {
        "name": "SHA-512",
        "bits": 512,
        "broken": False,
        "note": "SHA-2 family with a longer 512-bit digest.",
    },
    "sha3_256": {
        "name": "SHA3-256",
        "bits": 256,
        "broken": False,
        "note": "SHA-3 (Keccak) — a completely different design from SHA-2, standardised in 2015.",
    },
    "blake2b": {
        "name": "BLAKE2b",
        "bits": 512,
        "broken": False,
        "note": "Fast modern hash, at least as secure as SHA-3.",
    },
}

AVALANCHE_NOTE = (
    "A good hash changes about half (≈ 50 %) of its output bits even when the input "
    "changes by a single bit, so similar inputs give completely different digests."
)


def _normalize_algorithm(algorithm: str) -> str:
    """Map names like "SHA-256", "sha3-256" or "SHA3_256" to the keys of ALGORITHMS."""
    key = str(algorithm).strip().lower().replace("-", "").replace("_", "")
    known = {name.replace("_", ""): name for name in ALGORITHMS}
    if key not in known:
        raise ValueError(f"Algorithm must be one of: {', '.join(ALGORITHMS)}.")
    return known[key]


def _new_hasher(algorithm: str):
    """Create a hashlib object for a normalised algorithm name."""
    # usedforsecurity=False marks MD5 / SHA-1 as teaching-only use, so they keep
    # working on systems that block them for real security (FIPS mode).
    return hashlib.new(algorithm, usedforsecurity=not ALGORITHMS[algorithm]["broken"])


def _result(algorithm: str, hasher, size: int) -> dict:
    """Build the common hash result dictionary."""
    info = ALGORITHMS[algorithm]
    security_note = info["note"]
    if info["broken"]:
        security_note += f" {EDUCATIONAL_LABEL}."
    return {
        "algorithm": algorithm,
        "name": info["name"],
        "hash": hasher.hexdigest(),
        "bits": info["bits"],
        "broken": info["broken"],
        "security_note": security_note,
        "size": size,
    }


def hash_bytes(data: bytes, algorithm: str = "sha256") -> dict:
    """Hash raw bytes.

    Returns ``{"algorithm", "name", "hash", "bits", "broken", "security_note", "size"}``
    where ``hash`` is the hex digest and ``size`` the number of input bytes.
    ``broken`` is True for MD5 and SHA-1.

    Raises:
        ValueError: for an unknown algorithm.
    """
    name = _normalize_algorithm(algorithm)
    hasher = _new_hasher(name)
    hasher.update(data)
    return _result(name, hasher, len(data))


def hash_text(text: str, algorithm: str = "sha256") -> dict:
    """Hash text (encoded as UTF-8). Same result shape as :func:`hash_bytes`.

    >>> hash_text("Hello", "sha256")["hash"]
    '185f8db32271fe25f561a6fc938b2e264306ec304eda518007d1764826381969'

    Raises:
        ValueError: for an unknown algorithm.
    """
    return hash_bytes(text.encode("utf-8"), algorithm)


def hash_file(fileobj: BinaryIO, algorithm: str = "sha256") -> dict:
    """Hash a file opened in binary mode, reading it in 64 KB chunks.

    Feeding the hash piece by piece gives exactly the same digest as hashing
    all the bytes at once, but uses only 64 KB of memory however big the
    file is. Same result shape as :func:`hash_bytes`.

    Raises:
        ValueError: for an unknown algorithm, or a file opened in text mode.
    """
    name = _normalize_algorithm(algorithm)
    hasher = _new_hasher(name)
    size = 0
    while chunk := fileobj.read(CHUNK_SIZE):
        if isinstance(chunk, str):
            raise ValueError("Open the file in binary mode ('rb') to hash it.")
        hasher.update(chunk)
        size += len(chunk)
    return _result(name, hasher, size)


def compare(h1: str, h2: str) -> bool:
    """Check whether two hex digests are equal, in constant time.

    Letter case and surrounding spaces are ignored. ``hmac.compare_digest``
    takes the same time whether the first or the last character differs, so
    an attacker cannot guess a secret value one character at a time by
    measuring how long the check takes (a timing attack).
    """
    a = str(h1).strip().lower().encode("utf-8")
    b = str(h2).strip().lower().encode("utf-8")
    return hmac.compare_digest(a, b)


def avalanche(a: str, b: str) -> dict:
    """Show the avalanche effect: hash two inputs with SHA-256 and count differing bits.

    Returns ``{"algorithm", "hash_a", "hash_b", "differing_bits", "total_bits",
    "percent", "diff_bits", "input_differing_bits", "note"}``. ``diff_bits`` is a
    256-character string with "1" wherever the two digests differ (the XOR of
    the digests). ``input_differing_bits`` counts the differing bits of the two
    inputs when they have the same byte length, otherwise it is None.
    """
    hash_a = hash_text(a, "sha256")["hash"]
    hash_b = hash_text(b, "sha256")["hash"]
    total_bits = ALGORITHMS["sha256"]["bits"]

    # XOR leaves a 1 exactly where the two digests have different bits.
    diff_bits = format(int(hash_a, 16) ^ int(hash_b, 16), f"0{total_bits}b")
    differing = diff_bits.count("1")

    bytes_a, bytes_b = a.encode("utf-8"), b.encode("utf-8")
    input_differing = None
    if len(bytes_a) == len(bytes_b):
        input_differing = sum((x ^ y).bit_count() for x, y in zip(bytes_a, bytes_b))

    return {
        "algorithm": "sha256",
        "hash_a": hash_a,
        "hash_b": hash_b,
        "differing_bits": differing,
        "total_bits": total_bits,
        "percent": round(100 * differing / total_bits, 2),
        "diff_bits": diff_bits,
        "input_differing_bits": input_differing,
        "note": AVALANCHE_NOTE,
    }


def _to_bytes(value: str | bytes, what: str) -> bytes:
    """Text is encoded as UTF-8; bytes are used as they are."""
    if isinstance(value, str):
        return value.encode("utf-8")
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    raise TypeError(f"{what} must be text or bytes.")


def hmac_create(message: str | bytes, key: str | bytes) -> str:
    """Create an HMAC-SHA256 tag (hex) for ``message`` under a secret ``key``.

        HMAC(K, m) = SHA256( (K ⊕ opad) ‖ SHA256( (K ⊕ ipad) ‖ m ) )

    Hashing twice with the key mixed in two different ways is what makes HMAC
    safe; the naive SHA256(key ‖ message) can be extended by an attacker
    without knowing the key (a length-extension attack).

    Raises:
        ValueError: if the key is empty.
    """
    key_bytes = _to_bytes(key, "Key")
    if not key_bytes:
        raise ValueError("HMAC key cannot be empty.")
    return hmac.new(key_bytes, _to_bytes(message, "Message"), hashlib.sha256).hexdigest()


def hmac_verify(message: str | bytes, key: str | bytes, mac: str) -> bool:
    """Check an HMAC-SHA256 tag. Returns False (never raises) for a wrong or malformed tag.

    The message is authentic only if recomputing the tag with the same key gives
    the same value; the comparison is constant-time (see :func:`compare`).

    Raises:
        ValueError: if the key is empty.
    """
    expected = hmac_create(message, key)
    if not isinstance(mac, str):
        return False
    return compare(expected, mac)
