"""
Catalog of every cipher and tool in the Cryptography Center: the registry
behind ``/api/crypto/classical/{cipher}``, the list for ``/ciphers`` and the
live speed comparison for ``/compare``.

Categories match the groups of the Cryptography Center page:
classical-substitution · classical-transposition · encoding · hashing ·
symmetric · asymmetric · signature.
"""

import time
from collections.abc import Callable
from dataclasses import dataclass
from types import ModuleType

from app.crypto.classical import affine, atbash, caesar, columnar, playfair, rail_fence, reverse, vigenere
from app.crypto.modern import aes, encoding, hashing, hybrid, rsa, signatures
from app.crypto.utils import EDUCATIONAL_LABEL

API = "/api/crypto"


@dataclass(frozen=True)
class ClassicalCipher:
    """A classical cipher reachable at /classical/{id}/encrypt|decrypt."""

    id: str
    name: str
    module: ModuleType
    category: str
    key_params: tuple[str, ...]
    lab: int
    key_space: str
    security_bits: float
    sample_key: dict

    @property
    def security_note(self) -> str:
        return self.module.SECURITY_NOTE


CLASSICAL: dict[str, ClassicalCipher] = {
    cipher.id: cipher
    for cipher in [
        ClassicalCipher("reverse", "Reverse", reverse, "classical-transposition", (), 4,
                        "1 — no key at all", 0, {}),
        ClassicalCipher("caesar", "Caesar", caesar, "classical-substitution", ("shift",), 5,
                        "25 shifts", 4.6, {"shift": 3}),
        ClassicalCipher("atbash", "Atbash", atbash, "classical-substitution", (), 4,
                        "1 — no key at all", 0, {}),
        ClassicalCipher("affine", "Affine", affine, "classical-substitution", ("a", "b"), 4,
                        "312 keys (12 × 26)", 8.3, {"a": 5, "b": 8}),
        ClassicalCipher("vigenere", "Vigenère", vigenere, "classical-substitution", ("key",), 4,
                        "26^k for a k-letter key (47 bits at k = 10)", 47.0, {"key": "LEMON"}),
        ClassicalCipher("playfair", "Playfair", playfair, "classical-substitution", ("key",), 6,
                        "≈ 25! key squares", 83.7, {"key": "MONARCHY"}),
        ClassicalCipher("railfence", "Rail Fence", rail_fence, "classical-transposition", ("rails",), 4,
                        "9 rail counts (2–10)", 3.2, {"rails": 3}),
        ClassicalCipher("columnar", "Columnar transposition", columnar, "classical-transposition", ("key",), 4,
                        "k! column orders for a k-letter key (15 bits at k = 8)", 15.3, {"key": "ZEBRAS"}),
    ]
}


def cipher_list() -> list[dict]:
    """Everything the Cryptography Center offers, with category, key parameters, lab and security level."""
    items = [
        {
            "id": c.id, "name": c.name, "category": c.category, "key_params": list(c.key_params),
            "lab": c.lab, "security": "educational", "security_note": c.security_note,
            "endpoint": f"{API}/classical/{c.id}/encrypt",
        }
        for c in CLASSICAL.values()
    ]
    items += [
        {
            "id": fmt, "name": fmt.capitalize() if fmt != "base64" else "Base64", "category": "encoding",
            "key_params": [], "lab": 4, "security": "not-encryption", "security_note": encoding.NOTE,
            "endpoint": f"{API}/encode/{fmt}",
        }
        for fmt in encoding.FORMATS
    ]
    items += [
        {
            "id": name, "name": info["name"], "category": "hashing", "key_params": [], "lab": 4,
            "security": "broken" if info["broken"] else "secure",
            "security_note": info["note"] + (f" {EDUCATIONAL_LABEL}." if info["broken"] else ""),
            "endpoint": f"{API}/hash",
        }
        for name, info in hashing.ALGORITHMS.items()
    ]
    items += [
        {"id": "hmac-sha256", "name": "HMAC-SHA256", "category": "hashing", "key_params": ["key"], "lab": 11,
         "security": "secure", "security_note": "Keyed hash: proves integrity and that the sender knows the key.",
         "endpoint": f"{API}/hmac/create"},
        {"id": "aes-256-gcm", "name": "AES-256-GCM", "category": "symmetric", "key_params": ["password or key"],
         "lab": 4, "security": "secure", "security_note": aes.SECURITY_NOTE, "endpoint": f"{API}/aes/encrypt"},
        {"id": "aes-ecb", "name": "AES-ECB (demo)", "category": "symmetric", "key_params": [], "lab": 4,
         "security": "educational", "security_note": aes.ECB_NOTE, "endpoint": f"{API}/aes/ecb-demo"},
        {"id": "rsa-oaep", "name": "RSA-OAEP", "category": "asymmetric", "key_params": ["public_pem", "private_pem"],
         "lab": 11, "security": "secure", "security_note": rsa.SECURITY_NOTE, "endpoint": f"{API}/rsa/encrypt"},
        {"id": "rsa-textbook", "name": "Textbook RSA", "category": "asymmetric", "key_params": ["p", "q", "e"],
         "lab": 11, "security": "educational", "security_note": rsa.TEXTBOOK_NOTE, "endpoint": f"{API}/rsa/textbook"},
        {"id": "hybrid", "name": "Hybrid (RSA + AES)", "category": "asymmetric",
         "key_params": ["public_pem", "private_pem"], "lab": 11, "security": "secure",
         "security_note": hybrid.SECURITY_NOTE, "endpoint": f"{API}/hybrid/encrypt"},
        {"id": "ed25519", "name": "Ed25519", "category": "signature", "key_params": ["private_pem", "public_pem"],
         "lab": 11, "security": "secure", "security_note": signatures.SECURITY_NOTE, "endpoint": f"{API}/sign"},
        {"id": "rsa-pss", "name": "RSA-PSS", "category": "signature", "key_params": ["private_pem", "public_pem"],
         "lab": 11, "security": "secure", "security_note": signatures.SECURITY_NOTE, "endpoint": f"{API}/sign"},
    ]
    return items


# --- Live speed comparison ---------------------------------------------------

#: 1 KB of letters — every tool below processes this same sample.
SAMPLE = ("THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG" * 30)[:1024]


def _ms_per_run(fn: Callable[[], object], runs: int) -> float:
    """Average milliseconds per call of ``fn`` over ``runs`` calls."""
    start = time.perf_counter()
    for _ in range(runs):
        fn()
    return round((time.perf_counter() - start) * 1000 / runs, 4)


def compare() -> dict:
    """Compare every tool: category, security, key space and live speed on 1 KB.

    The benchmark keys (an AES key, an RSA key pair, signing keys) are created
    for this call only and discarded when it returns — none are kept.
    """
    rows = []
    for c in CLASSICAL.values():
        rows.append({
            "id": c.id, "name": c.name, "category": c.category, "lab": c.lab, "security": "educational",
            "key_space": c.key_space, "security_bits": c.security_bits,
            "ms_per_kb": _ms_per_run(lambda c=c: c.module.encrypt(SAMPLE, **c.sample_key), 10),
        })

    aes_key = aes.generate_key()
    rsa_keys = rsa.generate_keypair(2048)
    ed_keys = signatures.generate_signing_keypair("ed25519")

    rows += [
        {"id": "base64", "name": "Base64", "category": "encoding", "lab": 4, "security": "not-encryption",
         "key_space": "none — anyone can decode", "security_bits": 0,
         "ms_per_kb": _ms_per_run(lambda: encoding.to_base64(SAMPLE), 50)},
        {"id": "md5", "name": "MD5", "category": "hashing", "lab": 4, "security": "broken",
         "key_space": "no key (128-bit digest, collisions found)", "security_bits": None,
         "ms_per_kb": _ms_per_run(lambda: hashing.hash_text(SAMPLE, "md5"), 50)},
        {"id": "sha256", "name": "SHA-256", "category": "hashing", "lab": 4, "security": "secure",
         "key_space": "no key (256-bit digest)", "security_bits": None,
         "ms_per_kb": _ms_per_run(lambda: hashing.hash_text(SAMPLE, "sha256"), 50)},
        {"id": "hmac-sha256", "name": "HMAC-SHA256", "category": "hashing", "lab": 11, "security": "secure",
         "key_space": "2^256 keys", "security_bits": 256,
         "ms_per_kb": _ms_per_run(lambda: hashing.hmac_create(SAMPLE, "benchmark-key"), 50)},
        {"id": "aes-256-gcm", "name": "AES-256-GCM (key)", "category": "symmetric", "lab": 4, "security": "secure",
         "key_space": "2^256 keys", "security_bits": 256,
         "ms_per_kb": _ms_per_run(lambda: aes.encrypt_text(SAMPLE, key=aes_key), 50)},
        {"id": "aes-256-gcm-password", "name": "AES-256-GCM (password)", "category": "symmetric", "lab": 4,
         "security": "secure", "key_space": "depends on the password", "security_bits": None,
         "ms_per_kb": _ms_per_run(lambda: aes.encrypt_text(SAMPLE, password="benchmark"), 1),
         "note": "Slow on purpose: Scrypt makes every password guess cost about this much."},
        {"id": "rsa-oaep", "name": "RSA-OAEP 2048", "category": "asymmetric", "lab": 11, "security": "secure",
         "key_space": "2048-bit modulus (≈ 112-bit security)", "security_bits": 112, "ms_per_kb": None,
         "note": "Cannot encrypt 1 KB: at most 190 bytes per message — use Hybrid."},
        {"id": "hybrid", "name": "Hybrid (RSA-2048 + AES)", "category": "asymmetric", "lab": 11,
         "security": "secure", "key_space": "RSA-2048 + 2^256 AES keys", "security_bits": 112,
         "ms_per_kb": _ms_per_run(lambda: hybrid.encrypt(SAMPLE, rsa_keys["public_pem"]), 5)},
        {"id": "ed25519", "name": "Ed25519 (sign)", "category": "signature", "lab": 11, "security": "secure",
         "key_space": "256-bit keys (≈ 128-bit security)", "security_bits": 128,
         "ms_per_kb": _ms_per_run(lambda: signatures.sign(SAMPLE, ed_keys["private_pem"]), 20)},
        {"id": "rsa-pss", "name": "RSA-PSS 2048 (sign)", "category": "signature", "lab": 11, "security": "secure",
         "key_space": "2048-bit modulus (≈ 112-bit security)", "security_bits": 112,
         "ms_per_kb": _ms_per_run(lambda: signatures.sign(SAMPLE, rsa_keys["private_pem"]), 5)},
    ]
    return {"sample_bytes": len(SAMPLE), "rows": rows}
