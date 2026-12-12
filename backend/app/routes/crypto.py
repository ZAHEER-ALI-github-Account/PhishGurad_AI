"""
Cryptography API — every tool of the crypto engine under ``/api/crypto``.

Security rules applied to every route here:
* R5 — only the cipher name, mode and input length are logged
  (``log_activity``); plaintext, passwords, keys and file names never are.
  Secrets travel only in request bodies, never in URLs (which servers log).
* Generated keys are returned once and never stored. Every response carries
  ``Cache-Control: no-store`` so browsers and proxies do not keep a copy.
* R6 — inputs are validated by the models in ``app.schemas.crypto``; files are
  limited to ``PG_MAX_UPLOAD_MB`` (10 MB) and processed in memory only.
* R7 — engine errors (ValueError / DecryptionError) become short HTTP 400s
  (see ``app.errors``); unknown ciphers / formats are 404.
"""

import hashlib as std_hashlib
from typing import Annotated
from urllib.parse import quote

from cryptography.hazmat.primitives.asymmetric import rsa as asym_rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi import APIRouter, Depends, File, Form, HTTPException, Path, Response, UploadFile
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.crypto.analysis import frequency
from app.crypto.classical import caesar, playfair
from app.crypto.modern import aes, encoding, hashing, hybrid, rsa, signatures
from app.database import get_db
from app.models.key import StoredKey
from app.schemas.crypto import (
    VaultExportRequest,
    VaultExportResponse,
    VaultKeyCreate,
    VaultKeyOut,
    MAX_SECRET,
    AesDecryptRequest,
    AesEncryptRequest,
    AesEncryptResponse,
    AesKeyResponse,
    AvalancheRequest,
    AvalancheResponse,
    BruteForceResponse,
    CipherInfo,
    CipherResponse,
    ClassicalRequest,
    CompareResponse,
    CrackResponse,
    DecodeRequest,
    EcbDemoRequest,
    EcbDemoResponse,
    EncodingResponse,
    FrequencyResponse,
    HashRequest,
    HashResponse,
    HmacCreateRequest,
    HmacResponse,
    HmacVerifyRequest,
    HybridDecryptRequest,
    HybridEncryptRequest,
    HybridEncryptResponse,
    KeyPairResponse,
    PlayfairSquareRequest,
    PlayfairSquareResponse,
    RsaDecryptRequest,
    RsaEncryptRequest,
    RsaKeygenRequest,
    SignatureResponse,
    SignKeygenRequest,
    SignRequest,
    TextbookRequest,
    TextbookResponse,
    TextRequest,
    TextResponse,
    TokenResponse,
    VerifyRequest,
    VerifyResponse,
    secret,
)
from app.security.deps import CurrentUser, no_store
from app.security.limits import read_upload
from app.security.vault import VaultUnavailable, decrypt_private_key, encrypt_private_key
from app.services.activity import log_activity
from app.services.auth import LOCKED_ERROR, AccountLocked, LoginFailed, authenticate
from app.services.crypto_catalog import CLASSICAL, cipher_list, compare

KEY_NOTE = (
    "Your private key is shown only this once. It is NOT stored on the server — "
    "save it somewhere safe now."
)

TAG_INFO = "Crypto: overview"
TAG_CLASSICAL = "Crypto: classical ciphers"
TAG_ENCODING = "Crypto: encoding"
TAG_HASHING = "Crypto: hashing & HMAC"
TAG_AES = "Crypto: AES"
TAG_RSA = "Crypto: RSA & hybrid"
TAG_SIGN = "Crypto: digital signatures"

FILE_RESPONSE = {200: {"content": {"application/octet-stream": {}}, "description": "File download."}}


router = APIRouter(prefix="/api/crypto", dependencies=[Depends(no_store)])

DB = Annotated[Session, Depends(get_db)]
UploadPassword = Annotated[str, Form(min_length=1, max_length=MAX_SECRET)]


def _log(db: Session, action: str, cipher: str, mode: str, input_length: int, lab: int,
         user_id: int | None = None) -> None:
    """Record the operation — cipher name, mode and input length only (R5)."""
    log_activity(db, section="crypto", action=action, cipher=cipher, mode=mode,
                 input_length=input_length, lab_number=lab, user_id=user_id)


def _safe_filename(raw: str | None) -> str:
    """Keep only the base name of an uploaded file, without path parts or unsafe characters."""
    name = (raw or "").replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(ch for ch in name if ch.isprintable() and ch not in '"<>:|?*').strip(" .")
    return name[:150] or "file"


def _download(data: bytes, filename: str) -> Response:
    """Return bytes as a file download with a safe Content-Disposition header."""
    ascii_name = filename.encode("ascii", "replace").decode("ascii").replace("?", "_")
    disposition = f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(filename, safe='')}"
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={"Content-Disposition": disposition, "Cache-Control": "no-store"},
    )


# --- Overview ----------------------------------------------------------------

@router.get("/ciphers", response_model=list[CipherInfo], tags=[TAG_INFO])
def list_ciphers() -> list[dict]:
    """Every cipher and tool: category, key parameters, lab number and security level."""
    return cipher_list()


@router.get("/compare", response_model=CompareResponse, tags=[TAG_INFO])
def compare_ciphers() -> dict:
    """Comparison table of all tools with a live speed test on 1 KB of text."""
    return compare()


# --- Classical ciphers -------------------------------------------------------

def _run_classical(cipher_id: str, mode: str, body: ClassicalRequest, db: Session) -> dict:
    info = CLASSICAL.get(cipher_id.lower())
    if info is None:
        raise HTTPException(status_code=404, detail=f"Unknown cipher. Available: {', '.join(CLASSICAL)}.")

    missing = [param for param in info.key_params if getattr(body, param) is None]
    if missing:
        raise HTTPException(status_code=422, detail=f"{info.name} needs: {', '.join(missing)}.")
    key = {param: getattr(body, param) for param in info.key_params}

    run = info.module.encrypt if mode == "encrypt" else info.module.decrypt
    output = run(body.text, **key)
    steps = info.module.explain(body.text, mode, **key) if body.include_steps else []
    _log(db, "classical", info.id, mode, len(body.text), info.lab)
    return {
        "cipher": info.id, "mode": mode, "input": body.text, "output": output, "key_info": key,
        "steps": steps, "category": info.category, "security_note": info.security_note,
    }


CipherId = Annotated[str, Path(max_length=30, description=f"One of: {', '.join(CLASSICAL)}")]


@router.post("/classical/{cipher}/encrypt", response_model=CipherResponse, tags=[TAG_CLASSICAL])
def classical_encrypt(cipher: CipherId, body: ClassicalRequest, db: DB) -> dict:
    """Encrypt with a classical cipher; returns the output plus a step-by-step explanation."""
    return _run_classical(cipher, "encrypt", body, db)


@router.post("/classical/{cipher}/decrypt", response_model=CipherResponse, tags=[TAG_CLASSICAL])
def classical_decrypt(cipher: CipherId, body: ClassicalRequest, db: DB) -> dict:
    """Decrypt with a classical cipher; returns the output plus a step-by-step explanation."""
    return _run_classical(cipher, "decrypt", body, db)


@router.post("/classical/caesar/bruteforce", response_model=BruteForceResponse, tags=[TAG_CLASSICAL])
def caesar_bruteforce(body: TextRequest, db: DB) -> dict:
    """Try all 25 Caesar shifts, most English-looking first (Lab 05 attack)."""
    results = caesar.brute_force(body.text)
    _log(db, "classical", "caesar", "bruteforce", len(body.text), 5)
    return {"cipher": "caesar", "results": results, "security_note": caesar.SECURITY_NOTE}


@router.post("/classical/caesar/crack", response_model=CrackResponse, tags=[TAG_CLASSICAL])
def caesar_crack(body: TextRequest, db: DB) -> dict:
    """Break a Caesar ciphertext automatically with frequency analysis (Lab 05 attack)."""
    result = caesar.crack(body.text)
    _log(db, "classical", "caesar", "crack", len(body.text), 5)
    return {**result, "security_note": caesar.SECURITY_NOTE}


@router.post("/playfair/square", response_model=PlayfairSquareResponse, tags=[TAG_CLASSICAL])
def playfair_square(body: PlayfairSquareRequest, db: DB) -> dict:
    """Build the 5×5 Playfair key square for a key word (Lab 06)."""
    square = playfair.key_square(body.key)
    _log(db, "classical", "playfair", "square", len(body.key), 6)
    return {"square": square}


@router.post("/analysis/frequency", response_model=FrequencyResponse, tags=[TAG_CLASSICAL])
def analysis_frequency(body: TextRequest, db: DB) -> dict:
    """Letter counts and percentages next to normal English, with chi-squared and index of coincidence."""
    counts = frequency.letter_counts(body.text)
    total = sum(counts.values())
    _log(db, "analysis", "frequency", "analyze", len(body.text), 5)
    return {
        "total_letters": total,
        "counts": counts,
        "percentages": {letter: round(100 * c / total, 2) if total else 0.0 for letter, c in counts.items()},
        "english": frequency.ENGLISH_FREQUENCIES,
        "chi_squared": round(frequency.chi_squared(body.text), 2) if total else None,
        "index_of_coincidence": round(frequency.index_of_coincidence(body.text), 4) if total >= 2 else None,
    }


# --- Encoding ----------------------------------------------------------------

def _check_format(fmt: str) -> str:
    name = fmt.lower()
    if name not in encoding.FORMATS:
        raise HTTPException(status_code=404, detail=f"Unknown format. Available: {', '.join(encoding.FORMATS)}.")
    return name


Format = Annotated[str, Path(max_length=20, description="base64, hex or binary")]


@router.post("/encode/{fmt}", response_model=EncodingResponse, tags=[TAG_ENCODING])
def encode(fmt: Format, body: TextRequest, db: DB) -> dict:
    """Encode text as Base64, Hex or Binary. Encoding is NOT encryption."""
    name = _check_format(fmt)
    result = encoding.encode(body.text, name)
    _log(db, "encoding", name, "encode", len(body.text), 4)
    return result


@router.post("/decode/{fmt}", response_model=EncodingResponse, tags=[TAG_ENCODING])
def decode(fmt: Format, body: DecodeRequest, db: DB) -> dict:
    """Decode Base64, Hex or Binary back to text — no key needed, which is the point."""
    name = _check_format(fmt)
    result = encoding.decode(body.data, name)
    _log(db, "encoding", name, "decode", len(body.data), 4)
    return result


# --- Hashing and HMAC --------------------------------------------------------

@router.post("/hash", response_model=HashResponse, tags=[TAG_HASHING])
def hash_text(body: HashRequest, db: DB) -> dict:
    """Hash text with md5, sha1, sha256, sha512, sha3_256 or blake2b."""
    result = hashing.hash_text(body.text, body.algorithm)
    _log(db, "hash", result["algorithm"], "hash", len(body.text), 4)
    return result


@router.post("/hash/file", response_model=HashResponse, tags=[TAG_HASHING])
def hash_file(
    db: DB,
    file: Annotated[UploadFile, File(description="Up to 10 MB.")],
    algorithm: Annotated[str, Form(max_length=20)] = "sha256",
) -> dict:
    """Hash an uploaded file (in memory; never saved)."""
    data = read_upload(file, settings.max_upload_bytes)
    result = hashing.hash_bytes(data, algorithm)
    _log(db, "hash", result["algorithm"], "hash-file", len(data), 9)
    return {**result, "filename": _safe_filename(file.filename)}


@router.post("/hash/avalanche", response_model=AvalancheResponse, tags=[TAG_HASHING])
def hash_avalanche(body: AvalancheRequest, db: DB) -> dict:
    """Show the avalanche effect: how many SHA-256 bits change between two inputs."""
    result = hashing.avalanche(body.a, body.b)
    _log(db, "hash", "sha256", "avalanche", len(body.a) + len(body.b), 4)
    return result


@router.post("/hmac/create", response_model=HmacResponse, tags=[TAG_HASHING])
def hmac_create(body: HmacCreateRequest, db: DB) -> dict:
    """Create an HMAC-SHA256 tag for a message under a secret key."""
    mac = hashing.hmac_create(body.message, secret(body.key))
    _log(db, "hmac", "hmac-sha256", "create", len(body.message), 11)
    return {"algorithm": "HMAC-SHA256", "mac": mac}


@router.post("/hmac/verify", response_model=VerifyResponse, tags=[TAG_HASHING])
def hmac_verify(body: HmacVerifyRequest, db: DB) -> dict:
    """Check an HMAC-SHA256 tag; ``valid`` is false if the message, key or tag differ."""
    valid = hashing.hmac_verify(body.message, secret(body.key), body.mac)
    _log(db, "hmac", "hmac-sha256", "verify", len(body.message), 11)
    return {"valid": valid}


# --- AES ---------------------------------------------------------------------

@router.post("/aes/key", response_model=AesKeyResponse, tags=[TAG_AES])
def aes_key(db: DB) -> dict:
    """Generate a random AES-256 key (Base64). The server does not keep it."""
    key = aes.generate_key()
    _log(db, "aes", "aes-256-gcm", "keygen", 0, 4)
    return {"key": key, "bits": 256, "note": "Save this key — it is not stored on the server and cannot be recovered."}


@router.post("/aes/encrypt", response_model=AesEncryptResponse, tags=[TAG_AES])
def aes_encrypt(body: AesEncryptRequest, db: DB) -> dict:
    """Encrypt text with AES-256-GCM using either a password (Scrypt) or a key."""
    token = aes.encrypt_text(body.text, password=secret(body.password), key=secret(body.key))
    _log(db, "aes", "aes-256-gcm", "encrypt", len(body.text), 4)
    return {
        "token": token, "algorithm": "AES-256-GCM", "kdf": "scrypt" if body.password is not None else None,
        "security_note": aes.SECURITY_NOTE,
    }


@router.post("/aes/decrypt", response_model=TextResponse, tags=[TAG_AES])
def aes_decrypt(body: AesDecryptRequest, db: DB) -> dict:
    """Decrypt an AES-256-GCM token. A wrong password/key or any change gives HTTP 400."""
    text = aes.decrypt_text(body.token, password=secret(body.password), key=secret(body.key))
    _log(db, "aes", "aes-256-gcm", "decrypt", len(body.token), 4)
    return {"text": text}


@router.post("/aes/encrypt-file", response_class=Response, responses=FILE_RESPONSE, tags=[TAG_AES])
def aes_encrypt_file(
    db: DB,
    file: Annotated[UploadFile, File(description="Up to 10 MB.")],
    password: UploadPassword,
) -> Response:
    """Encrypt a file with a password. Downloads ``<name>.pgenc``; nothing is saved on the server."""
    data = read_upload(file, settings.max_upload_bytes)
    encrypted = aes.encrypt_file(data, password)
    _log(db, "aes", "aes-256-gcm", "encrypt-file", len(data), 4)
    return _download(encrypted, _safe_filename(file.filename) + ".pgenc")


@router.post("/aes/decrypt-file", response_class=Response, responses=FILE_RESPONSE, tags=[TAG_AES])
def aes_decrypt_file(
    db: DB,
    file: Annotated[UploadFile, File(description="A .pgenc file, up to 10 MB.")],
    password: UploadPassword,
) -> Response:
    """Decrypt a ``.pgenc`` file. Downloads it under its original name."""
    data = read_upload(file, settings.max_upload_bytes)
    decrypted = aes.decrypt_file(data, password)
    _log(db, "aes", "aes-256-gcm", "decrypt-file", len(data), 4)
    name = _safe_filename(file.filename)
    original = name[: -len(".pgenc")] if name.lower().endswith(".pgenc") and len(name) > 6 else f"decrypted-{name}"
    return _download(decrypted, original)


@router.post("/aes/ecb-demo", response_model=EcbDemoResponse, tags=[TAG_AES])
def aes_ecb_demo(body: EcbDemoRequest, db: DB) -> dict:
    """Why ECB is insecure: repeated blocks stay visible in ECB but not in GCM. Educational only."""
    result = aes.ecb_demo(body.text, body.repeats)
    _log(db, "aes", "aes-ecb", "ecb-demo", len(body.text), 4)
    return result


# --- RSA and hybrid ------------------------------------------------------------

@router.post("/rsa/keygen", response_model=KeyPairResponse, tags=[TAG_RSA])
def rsa_keygen(body: RsaKeygenRequest, db: DB) -> dict:
    """Generate an RSA key pair. The private key is returned once and never stored."""
    keys = rsa.generate_keypair(body.bits, password=secret(body.password))
    _log(db, "rsa", "rsa-oaep", "keygen", 0, 11)
    return {**keys, "note": KEY_NOTE}


@router.post("/rsa/encrypt", response_model=TokenResponse, tags=[TAG_RSA])
def rsa_encrypt(body: RsaEncryptRequest, db: DB) -> dict:
    """Encrypt short text (≤ 190 bytes for RSA-2048) with RSA-OAEP-SHA256."""
    token = rsa.encrypt(body.text, body.public_pem)
    _log(db, "rsa", "rsa-oaep", "encrypt", len(body.text), 11)
    return {"token": token, "algorithm": "RSA-OAEP-SHA256", "security_note": rsa.SECURITY_NOTE}


@router.post("/rsa/decrypt", response_model=TextResponse, tags=[TAG_RSA])
def rsa_decrypt(body: RsaDecryptRequest, db: DB) -> dict:
    """Decrypt an RSA-OAEP token with the matching private key."""
    text = rsa.decrypt(body.token, secret(body.private_pem), password=secret(body.password))
    _log(db, "rsa", "rsa-oaep", "decrypt", len(body.token), 11)
    return {"text": text}


@router.post("/rsa/textbook", response_model=TextbookResponse, tags=[TAG_RSA])
def rsa_textbook(body: TextbookRequest, db: DB) -> dict:
    """Textbook RSA on small numbers with every step shown. Educational — not secure."""
    result = rsa.textbook(body.p, body.q, body.e, body.m)
    _log(db, "rsa", "rsa-textbook", "textbook", len(str(body.m)), 11)
    return result


@router.post("/hybrid/encrypt", response_model=HybridEncryptResponse, tags=[TAG_RSA])
def hybrid_encrypt(body: HybridEncryptRequest, db: DB) -> dict:
    """Encrypt text of any length: AES-256-GCM for the text, RSA-OAEP for the AES key."""
    package = hybrid.encrypt(body.text, body.public_pem)
    _log(db, "hybrid", "hybrid", "encrypt", len(body.text), 11)
    return {"package": package, "algorithm": "RSA-OAEP-SHA256 + AES-256-GCM", "security_note": hybrid.SECURITY_NOTE}


@router.post("/hybrid/decrypt", response_model=TextResponse, tags=[TAG_RSA])
def hybrid_decrypt(body: HybridDecryptRequest, db: DB) -> dict:
    """Decrypt a hybrid package with the matching RSA private key."""
    text = hybrid.decrypt(body.package.model_dump(), secret(body.private_pem), password=secret(body.password))
    _log(db, "hybrid", "hybrid", "decrypt", len(body.package.ciphertext), 11)
    return {"text": text}


# --- Digital signatures ------------------------------------------------------

@router.post("/sign/keygen", response_model=KeyPairResponse, tags=[TAG_SIGN])
def sign_keygen(body: SignKeygenRequest, db: DB) -> dict:
    """Generate an Ed25519 or RSA-PSS signing key pair. The private key is never stored."""
    keys = signatures.generate_signing_keypair(body.algorithm, password=secret(body.password), bits=body.bits)
    _log(db, "signature", body.algorithm, "keygen", 0, 11)
    return {**keys, "bits": body.bits if body.algorithm == "rsa-pss" else None, "note": KEY_NOTE}


@router.post("/sign", response_model=SignatureResponse, tags=[TAG_SIGN])
def sign(body: SignRequest, db: DB) -> dict:
    """Sign a message with an Ed25519 or RSA private key (RSA-PSS)."""
    signature = signatures.sign(body.message, secret(body.private_pem), password=secret(body.password))
    _log(db, "signature", "signature", "sign", len(body.message), 11)
    return {"signature": signature, "security_note": signatures.SECURITY_NOTE}


@router.post("/verify", response_model=VerifyResponse, tags=[TAG_SIGN])
def verify(body: VerifyRequest, db: DB) -> dict:
    """Verify a signature. ``valid`` is false for any change to the message or signature."""
    valid = signatures.verify(body.message, body.signature, body.public_pem)
    _log(db, "signature", "signature", "verify", len(body.message), 11)
    return {"valid": valid}


# --- Key vault (sign-in required) ---------------------------------------------
#
# Key GENERATION above never stores anything. The vault stores a key only when a
# signed-in user explicitly saves one here, and the private key is encrypted with
# AES-256-GCM under PG_MASTER_KEY (bound to the owner) before it is written.
# Listing the vault never returns private keys; revealing one requires the
# account password again.

TAG_VAULT = "Crypto: key vault (sign-in required)"
MAX_VAULT_KEYS = 50


def _public_der(public_key) -> bytes:
    return public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


def _key_algorithm(public_key) -> str:
    if isinstance(public_key, asym_rsa.RSAPublicKey):
        return f"rsa-{public_key.key_size}"
    if isinstance(public_key, Ed25519PublicKey):
        return "ed25519"
    raise ValueError("Only RSA and Ed25519 keys can be saved in the vault.")


def _vault_entry(key: StoredKey) -> dict:
    """A vault row as shown to its owner — deliberately without any private key data."""
    return {
        "id": key.id, "name": key.name, "algorithm": key.algorithm, "fingerprint": key.fingerprint,
        "has_private_key": key.private_key_encrypted is not None, "public_pem": key.public_pem,
        "created_at": key.created_at,
    }


def _owned_key(db: Session, user_id: int, key_id: int) -> StoredKey:
    """The user's own vault entry, or 404 (other users' entries look exactly like missing ones)."""
    key = db.get(StoredKey, key_id)
    if key is None or key.user_id != user_id:
        raise HTTPException(status_code=404, detail="Key not found in your vault.")
    return key


@router.get("/keys", response_model=list[VaultKeyOut], tags=[TAG_VAULT])
def vault_list(user: CurrentUser, db: DB) -> list[dict]:
    """Your saved keys: name, algorithm, fingerprint and public key. Private keys are never listed."""
    keys = db.scalars(
        select(StoredKey).where(StoredKey.user_id == user.id).order_by(StoredKey.id.desc())
    ).all()
    return [_vault_entry(key) for key in keys]


@router.post("/keys", response_model=VaultKeyOut, status_code=201, tags=[TAG_VAULT])
def vault_save(body: VaultKeyCreate, user: CurrentUser, db: DB) -> dict:
    """Save a key pair (or a public key only). The private key is encrypted before it is stored."""
    name = body.name.strip()
    if not name:
        raise ValueError("Give the key a name.")
    count = db.scalar(select(func.count()).select_from(StoredKey).where(StoredKey.user_id == user.id))
    if count >= MAX_VAULT_KEYS:
        raise ValueError(f"Your vault is full ({MAX_VAULT_KEYS} keys). Delete one first.")

    public_key = rsa.load_public_key(body.public_pem)
    algorithm = _key_algorithm(public_key)
    public_der = _public_der(public_key)

    encrypted = None
    if body.private_pem is not None:
        private_pem = secret(body.private_pem)
        private_key = rsa.load_private_key(private_pem, password=secret(body.pem_password))
        if _public_der(private_key.public_key()) != public_der:
            raise ValueError("That private key does not belong to this public key.")
        try:
            encrypted = encrypt_private_key(private_pem.strip() + "\n", user.id)
        except VaultUnavailable as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from None

    key = StoredKey(
        user_id=user.id,
        name=name,
        algorithm=algorithm,
        fingerprint=std_hashlib.sha256(public_der).hexdigest(),
        public_pem=public_key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode("ascii"),
        private_key_encrypted=encrypted,
    )
    db.add(key)
    db.commit()
    db.refresh(key)
    _log(db, "vault", algorithm, "save", 0, 11, user.id)
    return _vault_entry(key)


@router.post("/keys/{key_id}/export", response_model=VaultExportResponse, tags=[TAG_VAULT])
def vault_export(key_id: int, body: VaultExportRequest, user: CurrentUser, db: DB) -> dict:
    """Reveal one of your stored private keys. Requires your account password again."""
    key = _owned_key(db, user.id, key_id)
    if key.private_key_encrypted is None:
        raise HTTPException(status_code=404, detail="This vault entry has no private key.")
    try:
        # Same checks and lockout as signing in.
        authenticate(db, user.username, body.account_password.get_secret_value())
    except AccountLocked as exc:
        raise HTTPException(status_code=429, detail=LOCKED_ERROR, headers={"Retry-After": str(exc.retry_after)}) from None
    except LoginFailed:
        raise HTTPException(status_code=403, detail="Incorrect account password.") from None
    try:
        private_pem = decrypt_private_key(key.private_key_encrypted, user.id)
    except VaultUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from None
    _log(db, "vault", key.algorithm, "export", 0, 11, user.id)
    return {"private_pem": private_pem, "note": "Shown once. Save it somewhere safe and close this view."}


@router.delete("/keys/{key_id}", status_code=204, tags=[TAG_VAULT])
def vault_delete(key_id: int, user: CurrentUser, db: DB) -> Response:
    """Delete one of your saved keys."""
    key = _owned_key(db, user.id, key_id)
    algorithm = key.algorithm
    db.delete(key)
    db.commit()
    _log(db, "vault", algorithm, "delete", 0, 11, user.id)
    return Response(status_code=204, headers={"Cache-Control": "no-store"})
