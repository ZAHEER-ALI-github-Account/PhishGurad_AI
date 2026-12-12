"""
Encoding: Base64, Hex and Binary (Lab 04 — "encoding is not encryption").

Encoding changes how bytes are WRITTEN so they can travel through systems
that only handle certain characters (email, URLs, JSON). It uses no key:
anyone can decode it, so it gives no confidentiality at all.

Text is first turned into bytes with UTF-8, so any language works
(English, Urdu, emoji):

    "Hi"  →  bytes 0x48 0x69
          →  Base64 "SGk="   Hex "4869"   Binary "01001000 01101001"

Uses only the Python standard library (rule R3 is about real encryption,
which encoding is not).
"""

import base64
import binascii

NOTE = "Encoding is NOT encryption — anyone can reverse it without a key."

FORMATS = ("base64", "hex", "binary")


def _to_text(data: bytes) -> str:
    """Decode UTF-8 bytes into text with a friendly error."""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("The decoded bytes are not valid UTF-8 text.") from None


def to_base64(text: str) -> str:
    """Encode text as Base64: every 3 bytes (24 bits) become 4 characters of 6 bits.

    >>> to_base64("Hello")
    'SGVsbG8='
    """
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def from_base64(data: str) -> str:
    """Decode Base64 back to text. Whitespace and line breaks are ignored.

    Raises:
        ValueError: if the input is not valid Base64 or not UTF-8 text.
    """
    compact = "".join(data.split())
    try:
        raw = base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("Not valid Base64 — use A–Z, a–z, 0–9, + and /, with = padding.") from None
    return _to_text(raw)


def to_hex(text: str) -> str:
    """Encode text as hexadecimal: each byte becomes two digits 00–ff.

    >>> to_hex("Hello")
    '48656c6c6f'
    """
    return text.encode("utf-8").hex()


def from_hex(data: str) -> str:
    """Decode hexadecimal back to text. Spaces between bytes are allowed.

    Raises:
        ValueError: if the input is not pairs of hex digits or not UTF-8 text.
    """
    try:
        raw = bytes.fromhex("".join(data.split()))
    except ValueError:
        raise ValueError("Not valid hex — use pairs of digits 0–9 and a–f.") from None
    return _to_text(raw)


def to_binary(text: str) -> str:
    """Encode text as binary: each byte becomes 8 bits, separated by spaces.

    >>> to_binary("Hi")
    '01001000 01101001'
    """
    return " ".join(f"{byte:08b}" for byte in text.encode("utf-8"))


def from_binary(data: str) -> str:
    """Decode binary (groups of 8 bits, spaces optional) back to text.

    Raises:
        ValueError: if the input has characters other than 0/1, is not a
            multiple of 8 bits, or is not UTF-8 text.
    """
    bits = "".join(data.split())
    if any(bit not in "01" for bit in bits):
        raise ValueError("Not valid binary — use only 0 and 1.")
    if len(bits) % 8:
        raise ValueError("Not valid binary — the number of bits must be a multiple of 8 (one byte = 8 bits).")
    raw = bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))
    return _to_text(raw)


_ENCODERS = {"base64": to_base64, "hex": to_hex, "binary": to_binary}
_DECODERS = {"base64": from_base64, "hex": from_hex, "binary": from_binary}


def _check_format(fmt: str) -> str:
    """Return the format name in lowercase, or raise ValueError if it is unknown."""
    normalized = str(fmt).strip().lower()
    if normalized not in FORMATS:
        raise ValueError(f"Format must be one of: {', '.join(FORMATS)}.")
    return normalized


def encode(text: str, fmt: str) -> dict:
    """Encode text in the given format.

    Returns ``{"format", "mode", "output", "note"}``; the note always reminds
    that encoding is not encryption.

    Raises:
        ValueError: for an unknown format.
    """
    fmt = _check_format(fmt)
    return {"format": fmt, "mode": "encode", "output": _ENCODERS[fmt](text), "note": NOTE}


def decode(data: str, fmt: str) -> dict:
    """Decode data from the given format back to text.

    Returns ``{"format", "mode", "output", "note"}``.

    Raises:
        ValueError: for an unknown format or input that cannot be decoded.
    """
    fmt = _check_format(fmt)
    return {"format": fmt, "mode": "decode", "output": _DECODERS[fmt](data), "note": NOTE}
