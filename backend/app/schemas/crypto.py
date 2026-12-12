"""
Request and response models for the Cryptography API (``/api/crypto``).

Rule R6 limits: plaintext ≤ 10 000 characters. Fields that hold an ENCODED
or ENCRYPTED form of such a text (Base64 tokens, hex, binary) get larger
limits, because encoding makes text longer. Anything over a limit is
rejected with HTTP 422.

Secrets — passwords, AES keys, HMAC keys and private keys — are ``SecretStr``:
Python shows them as ``'**********'``, so they cannot leak into a log or an
error message by accident. Read them with :func:`secret`.
"""

from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, Field, SecretStr

MAX_TEXT = 10_000          # R6: plaintext and messages
MAX_KEY_WORD = 100         # classical key words (Playfair, Vigenère, Columnar)
MAX_SECRET = 1_024         # passwords, AES keys (Base64), HMAC keys
MAX_PEM = 10_000           # PEM keys (an encrypted RSA-3072 private key is about 3 300)
MAX_TOKEN = 60_000         # AES / hybrid ciphertext in Base64 for a 10 000-character text
MAX_ENCODED = 400_000      # Base64 / hex / binary form of a 10 000-character text
MAX_SIGNATURE = 2_000      # Base64 signature (RSA-3072 = 512 characters)
MAX_ECB_TEXT = 256         # the ECB demo repeats its text, so keep it short

PlainText = Annotated[str, Field(max_length=MAX_TEXT, description="Up to 10 000 characters.")]
KeyWord = Annotated[str, Field(max_length=MAX_KEY_WORD)]
Secret = Annotated[SecretStr, Field(min_length=1, max_length=MAX_SECRET)]
PublicPem = Annotated[str, Field(min_length=1, max_length=MAX_PEM, description="-----BEGIN PUBLIC KEY----- ...")]
PrivatePem = Annotated[SecretStr, Field(min_length=1, max_length=MAX_PEM,
                                        description="-----BEGIN PRIVATE KEY----- ...")]


def secret(value: SecretStr | None) -> str | None:
    """Unwrap a SecretStr (or None) at the moment the crypto engine needs it."""
    return value.get_secret_value() if value is not None else None


# --- Shared ------------------------------------------------------------------

class Step(BaseModel):
    """One step of a cipher explanation."""

    title: str
    detail: str
    data: Any = None


class TextRequest(BaseModel):
    text: PlainText


class TextResponse(BaseModel):
    text: str


class VerifyResponse(BaseModel):
    valid: bool


class KeyPairResponse(BaseModel):
    """A freshly generated key pair. The server does not keep a copy."""

    public_pem: str
    private_pem: str
    encrypted: bool
    bits: int | None = None
    algorithm: str | None = None
    note: str


class CipherInfo(BaseModel):
    id: str
    name: str
    category: str
    key_params: list[str]
    lab: int
    security: Literal["educational", "secure", "broken", "not-encryption"]
    security_note: str
    endpoint: str


class CompareRow(BaseModel):
    id: str
    name: str
    category: str
    lab: int
    security: str
    key_space: str
    security_bits: float | None
    ms_per_kb: float | None = Field(description="Average time to encrypt / process 1 KB, in ms.")
    note: str = ""


class CompareResponse(BaseModel):
    sample_bytes: int
    rows: list[CompareRow]


# --- Classical ciphers -------------------------------------------------------

class ClassicalRequest(BaseModel):
    """Text plus the key parameters of the chosen cipher (others are ignored)."""

    text: PlainText
    shift: int | None = Field(None, description="Caesar: 1–25")
    key: KeyWord | None = Field(None, description="Playfair, Vigenère, Columnar: key word")
    a: int | None = Field(None, description="Affine: multiplier coprime with 26")
    b: int | None = Field(None, description="Affine: shift 0–25")
    rails: int | None = Field(None, description="Rail Fence: 2–10")
    include_steps: bool = Field(True, description="Include the step-by-step explanation.")

    model_config = {"json_schema_extra": {"examples": [{"text": "HELLO", "shift": 3}]}}


class CipherResponse(BaseModel):
    """The common cipher response shape (BUILD.md B4)."""

    cipher: str
    mode: Literal["encrypt", "decrypt"]
    input: str
    output: str
    key_info: dict[str, Any]
    steps: list[Step]
    category: str
    security_note: str


class BruteForceRow(BaseModel):
    shift: int
    text: str
    score: float


class BruteForceResponse(BaseModel):
    cipher: str
    results: list[BruteForceRow]
    security_note: str


class CrackResponse(BaseModel):
    shift: int
    plaintext: str
    confidence: float
    security_note: str


class PlayfairSquareRequest(BaseModel):
    key: KeyWord


class PlayfairSquareResponse(BaseModel):
    square: list[list[str]]


class FrequencyResponse(BaseModel):
    total_letters: int
    counts: dict[str, int]
    percentages: dict[str, float]
    english: dict[str, float]
    chi_squared: float | None
    index_of_coincidence: float | None


# --- Encoding ----------------------------------------------------------------

class DecodeRequest(BaseModel):
    data: Annotated[str, Field(max_length=MAX_ENCODED)]


class EncodingResponse(BaseModel):
    format: str
    mode: Literal["encode", "decode"]
    output: str
    note: str


# --- Hashing and HMAC --------------------------------------------------------

class HashRequest(BaseModel):
    text: PlainText
    algorithm: Annotated[str, Field(max_length=20)] = "sha256"


class HashResponse(BaseModel):
    algorithm: str
    name: str
    hash: str
    bits: int
    broken: bool
    security_note: str
    size: int
    filename: str | None = None


class AvalancheRequest(BaseModel):
    a: PlainText
    b: PlainText


class AvalancheResponse(BaseModel):
    algorithm: str
    hash_a: str
    hash_b: str
    differing_bits: int
    total_bits: int
    percent: float
    diff_bits: str
    input_differing_bits: int | None
    note: str


class HmacCreateRequest(BaseModel):
    message: PlainText
    key: Secret


class HmacVerifyRequest(BaseModel):
    message: PlainText
    key: Secret
    mac: Annotated[str, Field(max_length=256)]


class HmacResponse(BaseModel):
    algorithm: str
    mac: str


# --- AES ---------------------------------------------------------------------

class AesKeyResponse(BaseModel):
    key: str
    bits: int
    note: str


class AesEncryptRequest(BaseModel):
    """Give EITHER a password OR a key (from /aes/key)."""

    text: PlainText
    password: Secret | None = None
    key: Secret | None = None


class AesEncryptResponse(BaseModel):
    token: str
    algorithm: str
    kdf: str | None
    security_note: str


class AesDecryptRequest(BaseModel):
    token: Annotated[str, Field(min_length=1, max_length=MAX_TOKEN)]
    password: Secret | None = None
    key: Secret | None = None


class EcbDemoRequest(BaseModel):
    text: Annotated[str, Field(min_length=1, max_length=MAX_ECB_TEXT)]
    repeats: Annotated[int, Field(ge=2, le=8)] = 3


class EcbDemoResponse(BaseModel):
    insecure: bool
    block_size: int
    repeats: int
    plaintext_blocks: list[str]
    ecb_blocks: list[str]
    gcm_blocks: list[str]
    ecb_repeated_blocks: int
    gcm_repeated_blocks: int
    security_note: str


# --- RSA and hybrid ------------------------------------------------------------

class RsaKeygenRequest(BaseModel):
    bits: Literal[2048, 3072] = 2048
    password: Secret | None = Field(None, description="Optional: encrypt the private key PEM.")


class RsaEncryptRequest(BaseModel):
    text: PlainText
    public_pem: PublicPem


class TokenResponse(BaseModel):
    token: str
    algorithm: str
    security_note: str


class RsaDecryptRequest(BaseModel):
    token: Annotated[str, Field(min_length=1, max_length=2_000)]
    private_pem: PrivatePem
    password: Secret | None = None


class TextbookRequest(BaseModel):
    p: int
    q: int
    e: int
    m: int

    model_config = {"json_schema_extra": {"examples": [{"p": 61, "q": 53, "e": 17, "m": 65}]}}


class TextbookResponse(BaseModel):
    p: int
    q: int
    n: int
    phi: int
    e: int
    d: int
    m: int
    c: int
    decrypted: int
    public_key: dict[str, int]
    private_key: dict[str, int]
    steps: list[Step]
    insecure: bool
    security_note: str


class HybridEncryptRequest(BaseModel):
    text: PlainText
    public_pem: PublicPem


class HybridPackage(BaseModel):
    wrapped_key: Annotated[str, Field(max_length=2_000)]
    nonce: Annotated[str, Field(max_length=100)]
    ciphertext: Annotated[str, Field(max_length=MAX_TOKEN)]


class HybridEncryptResponse(BaseModel):
    package: HybridPackage
    algorithm: str
    security_note: str


class HybridDecryptRequest(BaseModel):
    package: HybridPackage
    private_pem: PrivatePem
    password: Secret | None = None


# --- Signatures --------------------------------------------------------------

class SignKeygenRequest(BaseModel):
    algorithm: Literal["ed25519", "rsa-pss"] = "ed25519"
    bits: Literal[2048, 3072] = Field(2048, description="RSA-PSS only.")
    password: Secret | None = Field(None, description="Optional: encrypt the private key PEM.")


class SignRequest(BaseModel):
    message: PlainText
    private_pem: PrivatePem
    password: Secret | None = None


class SignatureResponse(BaseModel):
    signature: str
    security_note: str


class VerifyRequest(BaseModel):
    message: PlainText
    signature: Annotated[str, Field(max_length=MAX_SIGNATURE)]
    public_pem: PublicPem


# --- Key vault (sign-in required) ---------------------------------------------

class VaultKeyCreate(BaseModel):
    """Save a key pair (or a public key only) to your vault."""

    name: Annotated[str, Field(min_length=1, max_length=60)]
    public_pem: PublicPem
    private_pem: PrivatePem | None = Field(None, description="Optional. Stored encrypted with PG_MASTER_KEY.")
    pem_password: Secret | None = Field(None, description="Only to check a password-protected private PEM; never stored.")


class VaultKeyOut(BaseModel):
    """A vault entry as listed — the private key is never included."""

    model_config = {"from_attributes": True}

    id: int
    name: str
    algorithm: str
    fingerprint: str
    has_private_key: bool
    public_pem: str
    created_at: datetime


class VaultExportRequest(BaseModel):
    """Re-enter your account password to reveal a stored private key."""

    account_password: Annotated[SecretStr, Field(min_length=1, max_length=1024)]


class VaultExportResponse(BaseModel):
    private_pem: str
    note: str
