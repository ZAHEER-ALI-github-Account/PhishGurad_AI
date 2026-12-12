"""
RSA asymmetric encryption (Lab 11) — real RSA-OAEP and "textbook" RSA.

Asymmetric means two different keys: the PUBLIC key encrypts and can be
shared with everyone; only the matching PRIVATE key decrypts. RSA's security
rests on factoring: multiplying two big primes p × q = n is easy, but
recovering p and q from n is infeasible for 2048-bit n.

The maths (see :func:`textbook`):

    n = p · q            φ(n) = (p − 1)(q − 1)
    e with gcd(e, φ) = 1 d = e⁻¹ mod φ(n)
    encrypt  c = m^e mod n          decrypt  m = c^d mod n

Real RSA never encrypts the raw number like that. OAEP padding mixes in
randomness and structure first (here SHA-256 with MGF1-SHA256), so the same
message encrypts differently each time and ciphertexts cannot be tampered
with in useful ways. The price: only a small message fits — at most
k − 2·32 − 2 bytes for a k-byte key (190 bytes for RSA-2048). Longer messages
use Hybrid encryption (``hybrid.py``).

Keys are exchanged as PEM text: public keys in SubjectPublicKeyInfo format
("BEGIN PUBLIC KEY"), private keys in PKCS#8 ("BEGIN PRIVATE KEY", or
"BEGIN ENCRYPTED PRIVATE KEY" when protected with a password).

Rule R3: real RSA uses the ``cryptography`` library. Only the textbook demo
does the maths by hand, and it is marked insecure.
"""

import base64
import binascii

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric import rsa as asym_rsa

from app.crypto.modern.aes import DecryptionError
from app.crypto.utils import EDUCATIONAL_LABEL, gcd, mod_inverse, step

ALLOWED_BITS = (2048, 3072)
PUBLIC_EXPONENT = 65537          # the standard e: prime, and fast to compute with
SHA256_BYTES = 32

#: The largest primes the textbook demo accepts (keeps its primality check instant).
MAX_TEXTBOOK_PRIME = 10**9

DECRYPTION_FAILED = "Decryption failed: wrong key or data was modified"

SECURITY_NOTE = (
    "RSA-OAEP with SHA-256 — secure for short messages such as keys; use Hybrid "
    "encryption for anything longer."
)
TEXTBOOK_NOTE = (
    "Textbook RSA has no padding: the same message always gives the same ciphertext, "
    "ciphertexts can be manipulated, and small primes are factored instantly. "
    f"{EDUCATIONAL_LABEL}."
)


def oaep() -> padding.OAEP:
    """The OAEP padding used everywhere in this project: SHA-256 with MGF1-SHA256."""
    return padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def max_plaintext_bytes(key_size_bits: int) -> int:
    """Largest message (in bytes) RSA-OAEP-SHA256 can encrypt: k − 2·32 − 2.

    >>> max_plaintext_bytes(2048)
    190
    """
    return key_size_bits // 8 - 2 * SHA256_BYTES - 2


# --- Keys and PEM ------------------------------------------------------------

def _pem_bytes(pem: str | bytes) -> bytes:
    if isinstance(pem, bytes):
        return pem
    if isinstance(pem, str) and pem.strip():
        return pem.strip().encode("utf-8")
    raise ValueError("Key cannot be empty — paste the PEM text.")


def export_keypair(private_key, password: str | None = None) -> dict:
    """Turn a private key object into PEM text for both keys.

    Returns ``{"public_pem", "private_pem", "encrypted"}``. With a password the
    private key is stored encrypted ("BEGIN ENCRYPTED PRIVATE KEY").

    Raises:
        ValueError: if the password is an empty string.
    """
    if password is None:
        encryption = serialization.NoEncryption()
    elif isinstance(password, str) and password:
        encryption = serialization.BestAvailableEncryption(password.encode("utf-8"))
    else:
        raise ValueError("Key password cannot be empty — leave it out for an unprotected key.")

    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption
    ).decode("ascii")
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    return {"public_pem": public_pem, "private_pem": private_pem, "encrypted": password is not None}


def generate_keypair(bits: int = 2048, password: str | None = None) -> dict:
    """Generate an RSA key pair (e = 65537) and return it as PEM text.

    Returns ``{"bits", "public_pem", "private_pem", "encrypted"}``.

    Raises:
        ValueError: if ``bits`` is not 2048 or 3072, or the password is empty.
    """
    if isinstance(bits, bool) or bits not in ALLOWED_BITS:
        raise ValueError("RSA key size must be 2048 or 3072 bits.")
    private_key = asym_rsa.generate_private_key(public_exponent=PUBLIC_EXPONENT, key_size=bits)
    return {"bits": bits, **export_keypair(private_key, password)}


def load_public_key(public_pem: str | bytes):
    """Load any PEM public key (RSA or Ed25519).

    Raises:
        ValueError: if the text is not a valid PEM public key.
    """
    try:
        return serialization.load_pem_public_key(_pem_bytes(public_pem))
    except (ValueError, TypeError, UnsupportedAlgorithm):
        raise ValueError(
            "Not a valid public key — paste the PEM that starts with -----BEGIN PUBLIC KEY-----."
        ) from None


def load_private_key(private_pem: str | bytes, password: str | None = None):
    """Load any PEM private key (RSA or Ed25519), unlocking it with ``password`` if protected.

    Raises:
        ValueError: if the PEM is invalid, the password is missing or wrong, or a
            password was given for a key that is not protected.
    """
    pem = _pem_bytes(private_pem)
    password_bytes = password.encode("utf-8") if password else None
    try:
        return serialization.load_pem_private_key(pem, password=password_bytes)
    except TypeError:
        if password_bytes is None:
            raise ValueError("This private key is password-protected — enter its password.") from None
        raise ValueError("This private key is not password-protected — leave the password empty.") from None
    except (ValueError, UnsupportedAlgorithm):
        if b"ENCRYPTED" in pem and password_bytes is not None:
            raise ValueError("Wrong password for this private key.") from None
        raise ValueError(
            "Not a valid private key — paste the PEM that starts with -----BEGIN PRIVATE KEY-----."
        ) from None


def load_rsa_public_key(public_pem: str | bytes) -> asym_rsa.RSAPublicKey:
    """Load a PEM public key and check that it is an RSA key.

    Raises:
        ValueError: if the PEM is invalid or holds another kind of key (e.g. Ed25519).
    """
    key = load_public_key(public_pem)
    if not isinstance(key, asym_rsa.RSAPublicKey):
        raise ValueError("This is not an RSA public key.")
    return key


def load_rsa_private_key(private_pem: str | bytes, password: str | None = None) -> asym_rsa.RSAPrivateKey:
    """Load a PEM private key (unlocking it with ``password``) and check that it is an RSA key.

    Raises:
        ValueError: if the PEM or password is invalid, or it holds another kind of key.
    """
    key = load_private_key(private_pem, password)
    if not isinstance(key, asym_rsa.RSAPrivateKey):
        raise ValueError("This is not an RSA private key.")
    return key


# --- RSA-OAEP encryption -----------------------------------------------------

def encrypt(text: str, public_pem: str | bytes) -> str:
    """Encrypt short text with RSA-OAEP (SHA-256, MGF1-SHA256); returns Base64.

    OAEP adds randomness, so encrypting the same text twice gives different
    ciphertexts. The ciphertext is always exactly as long as the key (256 bytes
    for RSA-2048).

    Raises:
        ValueError: for an invalid public key, or text longer than the key allows
            (190 bytes for RSA-2048, 318 for RSA-3072) — use Hybrid encryption then.
    """
    public_key = load_rsa_public_key(public_pem)
    data = text.encode("utf-8")
    limit = max_plaintext_bytes(public_key.key_size)
    if len(data) > limit:
        raise ValueError(
            f"Text is too long for RSA-{public_key.key_size}: {len(data)} bytes, but at most "
            f"{limit} bytes fit. Use Hybrid encryption (RSA + AES) for longer messages."
        )
    return base64.b64encode(public_key.encrypt(data, oaep())).decode("ascii")


def decrypt(token: str, private_pem: str | bytes, password: str | None = None) -> str:
    """Decrypt an RSA-OAEP token from :func:`encrypt` with the matching private key.

    Raises:
        ValueError: for an invalid private key or key password.
        DecryptionError: "Decryption failed: wrong key or data was modified".
    """
    private_key = load_rsa_private_key(private_pem, password)
    try:
        ciphertext = base64.b64decode("".join(str(token).split()), validate=True)
    except (binascii.Error, ValueError):
        raise DecryptionError("Decryption failed: the ciphertext is not valid Base64.") from None
    try:
        plaintext = private_key.decrypt(ciphertext, oaep())
    except ValueError:
        # OAEP's padding check failed: wrong private key, or the ciphertext was changed.
        raise DecryptionError(DECRYPTION_FAILED) from None
    try:
        return plaintext.decode("utf-8")
    except UnicodeDecodeError:
        raise DecryptionError("Decryption worked, but the result is not text.") from None


# --- Textbook RSA (teaching only) ---------------------------------------------

def is_prime(n: int) -> bool:
    """Trial division: n is prime if no whole number from 2 to √n divides it."""
    if n < 2:
        return False
    if n < 4:
        return True
    if n % 2 == 0:
        return False
    i = 3
    while i * i <= n:   # a factor bigger than √n would pair with one smaller than √n
        if n % i == 0:
            return False
        i += 2
    return True


def _suggest_e(phi: int) -> int | None:
    """Smallest odd e ≥ 3 with gcd(e, φ) = 1, or None if there is none below φ."""
    for e in range(3, phi, 2):
        if gcd(e, phi) == 1:
            return e
    return None


def textbook(p: int, q: int, e: int, m: int) -> dict:
    """Run "textbook" RSA by hand on small numbers, with every step explained.

    Example (the classic one): p = 61, q = 53, e = 17, m = 65 gives n = 3233,
    φ = 3120, d = 2753 and c = 2790, and decrypting 2790 gives 65 back.

    Returns ``{"p", "q", "n", "phi", "e", "d", "m", "c", "decrypted",
    "public_key", "private_key", "steps", "insecure", "security_note"}``.

    Raises:
        ValueError: if p or q is not a prime up to 10⁹, p = q, gcd(e, φ) ≠ 1 or
            e is not between 1 and φ, or m is not from 0 to n − 1.
    """
    for name, value in (("p", p), ("q", q), ("e", e), ("m", m)):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"{name} must be a whole number.")
    for name, value in (("p", p), ("q", q)):
        if value > MAX_TEXTBOOK_PRIME:
            raise ValueError(f"{name} is too big for the textbook demo (at most 1 000 000 000).")
        if not is_prime(value):
            raise ValueError(f"{name} = {value} is not a prime number.")
    if p == q:
        raise ValueError("p and q must be two different primes.")

    n = p * q
    phi = (p - 1) * (q - 1)
    suggestion = _suggest_e(phi)
    if suggestion is None:
        raise ValueError(f"These primes are too small: φ(n) = {phi} leaves no valid e. Choose bigger primes.")
    if not 1 < e < phi:
        raise ValueError(f"e must be between 1 and φ(n) = {phi} (exclusive). Try e = {suggestion}.")
    common = gcd(e, phi)
    if common != 1:
        raise ValueError(
            f"e = {e} shares the factor {common} with φ(n) = {phi}, so it has no inverse d. "
            f"Try e = {suggestion}."
        )
    if not 0 <= m < n:
        raise ValueError(f"m must be from 0 to n − 1 = {n - 1}.")

    d = mod_inverse(e, phi)
    c = pow(m, e, n)            # fast modular exponentiation: m^e mod n
    decrypted = pow(c, d, n)
    ed = e * d

    steps = [
        step("Choose two primes", f"p = {p} and q = {q} are both prime.", {"p": p, "q": q}),
        step("Modulus", f"n = p × q = {p} × {q} = {n}. n is public; its factors stay secret.", {"n": n}),
        step(
            "Euler's totient",
            f"φ(n) = (p − 1)(q − 1) = {p - 1} × {q - 1} = {phi}.",
            {"phi": phi},
        ),
        step(
            "Public exponent",
            f"e = {e}, and gcd({e}, {phi}) = 1, so e has an inverse modulo φ(n).",
            {"e": e},
        ),
        step(
            "Private exponent",
            f"d = e⁻¹ mod φ(n) = {d} (extended Euclidean algorithm). "
            f"Check: {e} × {d} = {ed} = {ed // phi} × {phi} + 1.",
            {"d": d},
        ),
        step(
            "Keys",
            f"Public key (e, n) = ({e}, {n}); private key (d, n) = ({d}, {n}).",
            {"public_key": {"e": e, "n": n}, "private_key": {"d": d, "n": n}},
        ),
        step("Encrypt", f"c = m^e mod n = {m}^{e} mod {n} = {c}.", {"c": c}),
        step("Decrypt", f"m = c^d mod n = {c}^{d} mod {n} = {decrypted}.", {"m": decrypted}),
        step("Security", TEXTBOOK_NOTE),
    ]
    return {
        "p": p, "q": q, "n": n, "phi": phi, "e": e, "d": d,
        "m": m, "c": c, "decrypted": decrypted,
        "public_key": {"e": e, "n": n},
        "private_key": {"d": d, "n": n},
        "steps": steps,
        "insecure": True,
        "security_note": TEXTBOOK_NOTE,
    }
