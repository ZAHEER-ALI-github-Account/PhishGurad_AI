"""
Lab 12 — Steganography: hiding a message inside a PNG image.

Cryptography hides WHAT a message says; steganography hides THAT a message
exists. Here each pixel's red, green and blue values (0–255) give up their
least significant bit (LSB). Changing the last bit changes a colour value by
at most 1 out of 255 — invisible to the eye.

Layout of the hidden bits, in pixel order (R, G, B, R, G, B, …):

    [ 32-bit message length, big-endian ][ message as UTF-8 bytes ]

so an image of w × h pixels can hide  w × h × 3 / 8 − 4  bytes.

* PNG only: PNG is lossless, so every bit survives. JPEG compression changes
  pixel values slightly, which would destroy the hidden bits — so JPEG is refused.
* Colour modes: palette (P) and greyscale images are converted to RGB before
  embedding. RGBA images keep their alpha channel exactly as it was — only the
  R, G and B values ever carry message bits.
* Hiding is NOT encryption: anyone who knows to look can read the bits. With a
  password the message is first encrypted with AES-256-GCM (Lab 04) —
  "encrypt-then-hide". Encrypted payloads start with a short marker so reveal()
  knows to ask for the password.
* An image without a message gives "No hidden message found": the length header
  must fit inside the image and the bytes must be valid, printable UTF-8.
* Images are limited to 10 megapixels (rule R6), checked before decoding.
"""

import base64
import io

import numpy as np
from PIL import Image, UnidentifiedImageError

from app.crypto.modern import aes

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
JPEG_SIGNATURE = b"\xff\xd8\xff"
HEADER_BITS = 32
MAX_PIXELS = 10_000_000
ENCRYPTED_MARKER = b"PGAI-ENC:"
MAX_MESSAGE_CHARS = 10_000

NO_MESSAGE = "No hidden message found in this image."
JPEG_REFUSED = (
    "JPEG images cannot hide data: JPEG compression changes pixel values slightly every time "
    "the image is saved, which destroys the hidden bits. Use a PNG (lossless) image instead."
)
NOT_PNG = "Only PNG images are supported — PNG is lossless, so the hidden bits survive."
INVALID_PNG = "This file is not a valid PNG image (it may be damaged or incomplete)."


def _too_large(width: int | None = None, height: int | None = None) -> ValueError:
    size = f"{width}×{height} is" if width else "The image is"
    return ValueError(f"Image too large: {size} over the {MAX_PIXELS // 1_000_000}-megapixel limit.")


def load_png(data: bytes) -> Image.Image:
    """Open PNG bytes as an RGB or RGBA image.

    JPEG and other formats are refused, the 10-megapixel limit is checked
    before any pixels are decoded, palette (P) and greyscale images become RGB,
    and RGBA stays RGBA so its alpha channel is untouched.

    Raises:
        ValueError: with a short explanation of what is wrong.
    """
    if data.startswith(JPEG_SIGNATURE):
        raise ValueError(JPEG_REFUSED)
    if not data.startswith(PNG_SIGNATURE):
        raise ValueError(NOT_PNG)
    try:
        image = Image.open(io.BytesIO(data))          # reads only the header
    except Image.DecompressionBombError:
        raise _too_large() from None                  # Pillow's own guard against huge images
    except (UnidentifiedImageError, OSError, SyntaxError):
        raise ValueError(INVALID_PNG) from None

    width, height = image.size
    if width * height > MAX_PIXELS:
        raise _too_large(width, height)
    try:
        image.load()                                  # decode the pixels
    except (OSError, SyntaxError, ValueError, Image.DecompressionBombError):
        raise ValueError(INVALID_PNG) from None

    if image.mode == "RGBA":
        return image
    if image.mode in ("LA", "PA"):
        return image.convert("RGBA")                  # keep a real alpha channel
    return image.convert("RGB")                       # P (palette), L, 1, I, … → RGB


def capacity_bytes(image: Image.Image) -> int:
    """How many message bytes the image can hide: w × h × 3 / 8 − 4 (the 32-bit length header)."""
    width, height = image.size
    return max(0, (width * height * 3) // 8 - HEADER_BITS // 8)


def image_info(data: bytes) -> dict:
    """Size and hiding capacity of a PNG."""
    image = load_png(data)
    width, height = image.size
    return {"width": width, "height": height, "pixels": width * height,
            "has_alpha": image.mode == "RGBA", "capacity_bytes": capacity_bytes(image)}


def _to_png(image: Image.Image) -> bytes:
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


def _rgb_values(image: Image.Image) -> tuple[np.ndarray, np.ndarray]:
    """The image as an array, and a flat copy of only its R, G, B values in pixel order."""
    pixels = np.array(image, dtype=np.uint8)
    return pixels, pixels[..., :3].reshape(-1).copy()


def hide(data: bytes, message: str, password: str | None = None) -> dict:
    """Hide a message in the LSBs of a PNG; returns the new PNG and statistics.

    Returns ``{"png", "diff_png", "capacity_bytes", "payload_bytes", "bits_changed", "encrypted"}``.
    ``diff_png`` is the amplified difference: white wherever a colour value changed.

    Raises:
        ValueError: for a non-PNG / oversized image, an empty or too-long message,
            or a message that does not fit in the image.
    """
    if not message:
        raise ValueError("Enter a message to hide.")
    if len(message) > MAX_MESSAGE_CHARS:
        raise ValueError(f"The message is limited to {MAX_MESSAGE_CHARS} characters.")
    image = load_png(data)

    if password:
        # Encrypt-then-hide: the hidden bits are AES-256-GCM ciphertext, not the message.
        payload = ENCRYPTED_MARKER + aes.encrypt_text(message, password=password).encode("ascii")
    else:
        payload = message.encode("utf-8")

    capacity = capacity_bytes(image)
    if len(payload) > capacity:
        raise ValueError(
            f"The message needs {len(payload)} bytes{' after encryption' if password else ''}, "
            f"but this {image.width}×{image.height} image can hide only {capacity}. "
            "Use a bigger image or a shorter message."
        )

    header = len(payload).to_bytes(HEADER_BITS // 8, "big")
    bits = np.unpackbits(np.frombuffer(header + payload, dtype=np.uint8))   # most significant bit first
    pixels, rgb = _rgb_values(image)
    original = rgb.copy()
    # Clear each value's last bit (& 0xFE), then set it to the message bit (| bit).
    rgb[: bits.size] = (rgb[: bits.size] & 0xFE) | bits
    pixels[..., :3] = rgb.reshape(image.height, image.width, 3)   # alpha (index 3) is never written
    stego = Image.fromarray(pixels)                                # h × w × 3 → RGB, h × w × 4 → RGBA

    # Amplified difference: a changed value (off by 1) becomes 255 so the eye can see where data went.
    changed = original != rgb
    diff = (changed.astype(np.uint8) * 255).reshape(image.height, image.width, 3)
    return {
        "png": _to_png(stego),
        "diff_png": _to_png(Image.fromarray(diff)),
        "capacity_bytes": capacity,
        "payload_bytes": len(payload),
        "bits_changed": int(changed.sum()),
        "encrypted": bool(password),
    }


def _looks_like_text(message: str) -> bool:
    """Real messages have no control characters apart from tab and line breaks."""
    return all(ch.isprintable() or ch in "\t\r\n" for ch in message)


def reveal(data: bytes, password: str | None = None) -> dict:
    """Read a hidden message back from a PNG made by :func:`hide`.

    Returns ``{"message", "encrypted", "payload_bytes"}``.

    Raises:
        ValueError: "No hidden message found in this image." when the length
            header does not fit the image or the bytes are not valid text; or a
            request for the password when the message is encrypted.
        DecryptionError: if the password is wrong (a subclass of ValueError).
    """
    image = load_png(data)
    _, rgb = _rgb_values(image)
    if rgb.size < HEADER_BITS:
        raise ValueError(NO_MESSAGE)

    # 1. The 32-bit length header must describe a payload that fits in this image.
    length = int.from_bytes(np.packbits(rgb[:HEADER_BITS] & 1).tobytes(), "big")
    if length == 0 or length > capacity_bytes(image):
        raise ValueError(NO_MESSAGE)
    payload = np.packbits(rgb[HEADER_BITS: HEADER_BITS + length * 8] & 1).tobytes()

    # 2. Encrypted payloads need the password.
    if payload.startswith(ENCRYPTED_MARKER):
        if not password:
            raise ValueError("This hidden message is encrypted — enter its password to reveal it.")
        token = payload[len(ENCRYPTED_MARKER):].decode("ascii", errors="replace")
        return {"message": aes.decrypt_text(token, password=password), "encrypted": True, "payload_bytes": length}

    # 3. Otherwise the bytes must be valid, printable UTF-8 text.
    try:
        message = payload.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(NO_MESSAGE) from None
    if not _looks_like_text(message):
        raise ValueError(NO_MESSAGE)
    return {"message": message, "encrypted": False, "payload_bytes": length}


def to_base64(png: bytes) -> str:
    """PNG bytes as Base64 text, for sending images inside JSON."""
    return base64.b64encode(png).decode("ascii")
