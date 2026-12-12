"""Tests for PNG LSB steganography (Lab 12)."""

import io
import struct
import zlib

import numpy as np
import pytest
from PIL import Image

from app.crypto.modern.aes import DecryptionError
from app.labs import lab12_stego as stego

MESSAGE = "Meet at gate 3 at 10:00 — سلام 🔐"


def png_bytes(image: Image.Image) -> bytes:
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


def noise_png(width=64, height=48, channels=3, seed=1) -> bytes:
    rng = np.random.default_rng(seed)
    shape = (height, width, channels) if channels > 1 else (height, width)
    return png_bytes(Image.fromarray(rng.integers(0, 256, shape, dtype=np.uint8)))


def open_png(data: bytes) -> Image.Image:
    return Image.open(io.BytesIO(data))


def embed_raw(data: bytes, raw: bytes) -> bytes:
    """Write raw bits into the LSBs exactly like hide() does, but without any checks."""
    image = stego.load_png(data)
    pixels = np.array(image)
    rgb = pixels[..., :3].reshape(-1).copy()
    bits = np.unpackbits(np.frombuffer(raw, dtype=np.uint8))
    rgb[: bits.size] = (rgb[: bits.size] & 0xFE) | bits
    pixels[..., :3] = rgb.reshape(image.height, image.width, 3)
    return png_bytes(Image.fromarray(pixels))


def png_header_only(width: int, height: int) -> bytes:
    """A PNG that only CLAIMS a size (no real pixel data) — like a decompression bomb."""
    def chunk(kind: bytes, payload: bytes) -> bytes:
        return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", zlib.crc32(kind + payload))
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return stego.PNG_SIGNATURE + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(b"")) + chunk(b"IEND", b"")


# --- Capacity and round trips ------------------------------------------------

def test_capacity_formula():
    info = stego.image_info(noise_png(64, 48))
    assert info["capacity_bytes"] == 64 * 48 * 3 // 8 - 4 == 1148
    assert (info["width"], info["height"], info["pixels"], info["has_alpha"]) == (64, 48, 3072, False)


def test_hide_and_reveal_identical():
    result = stego.hide(noise_png(), MESSAGE)
    revealed = stego.reveal(result["png"])
    assert revealed == {"message": MESSAGE, "encrypted": False, "payload_bytes": len(MESSAGE.encode())}
    assert result["payload_bytes"] == len(MESSAGE.encode())
    assert result["encrypted"] is False


def test_only_the_least_significant_bits_change():
    original = noise_png()
    result = stego.hide(original, MESSAGE)
    before = np.array(open_png(original), dtype=int)
    after = np.array(open_png(result["png"]), dtype=int)
    assert np.abs(after - before).max() <= 1                          # at most ±1 per colour value
    used_values = 32 + 8 * result["payload_bytes"]
    assert not np.any(before.reshape(-1)[used_values:] != after.reshape(-1)[used_values:])
    assert 0 < result["bits_changed"] <= used_values


def test_difference_image_marks_changed_values():
    result = stego.hide(noise_png(), MESSAGE)
    diff = np.array(open_png(result["diff_png"]))
    assert int((diff == 255).sum()) == result["bits_changed"]
    assert set(np.unique(diff)) <= {0, 255}


# --- Encrypt-then-hide -------------------------------------------------------

def test_encrypted_hide_needs_the_right_password():
    result = stego.hide(noise_png(), MESSAGE, password="pw-123")
    assert result["encrypted"] is True
    with pytest.raises(ValueError, match="encrypted"):
        stego.reveal(result["png"])
    with pytest.raises(DecryptionError):
        stego.reveal(result["png"], password="wrong")
    assert stego.reveal(result["png"], password="pw-123")["message"] == MESSAGE


def test_encrypted_payload_does_not_contain_the_plaintext():
    result = stego.hide(noise_png(), "TOP-SECRET-PLAN", password="pw-123")
    rgb = np.array(open_png(result["png"]))[..., :3].reshape(-1)
    hidden = np.packbits(rgb[32: 32 + result["payload_bytes"] * 8] & 1).tobytes()
    assert hidden.startswith(stego.ENCRYPTED_MARKER) and b"TOP-SECRET-PLAN" not in hidden


# --- Refusals -----------------------------------------------------------------

def test_over_capacity_rejected():
    tiny = noise_png(4, 4)                                          # 4·4·3/8 − 4 = 2 bytes
    with pytest.raises(ValueError, match="can hide only 2"):
        stego.hide(tiny, "hello")


def test_jpeg_rejected_with_explanation():
    buffer = io.BytesIO()
    Image.new("RGB", (32, 32), "white").save(buffer, format="JPEG")
    for func in (stego.image_info, stego.reveal, lambda d: stego.hide(d, "hi")):
        with pytest.raises(ValueError, match="JPEG compression"):
            func(buffer.getvalue())


@pytest.mark.parametrize("data, message", [
    (b"GIF89a....", "Only PNG"),
    (b"not an image at all", "Only PNG"),
])
def test_non_png_rejected(data, message):
    with pytest.raises(ValueError, match=message):
        stego.reveal(data)


def test_damaged_png_rejected():
    with pytest.raises(ValueError, match="not a valid PNG"):
        stego.reveal(noise_png()[:200])


def test_image_over_10_megapixels_rejected_without_decoding():
    with pytest.raises(ValueError, match="4000×3000 is over the 10-megapixel limit"):
        stego.reveal(png_header_only(4000, 3000))


def test_decompression_bomb_is_a_clean_error():
    with pytest.raises(ValueError, match="too large"):
        stego.image_info(png_header_only(30000, 30000))


def test_empty_or_too_long_message_rejected():
    with pytest.raises(ValueError):
        stego.hide(noise_png(), "")
    with pytest.raises(ValueError):
        stego.hide(noise_png(400, 400), "x" * 10_001)


# --- "No hidden message found" -------------------------------------------------

def test_solid_image_has_no_message():
    with pytest.raises(ValueError, match="No hidden message found"):
        stego.reveal(png_bytes(Image.new("RGB", (40, 40), (0, 0, 0))))


@pytest.mark.parametrize("seed", range(20))
def test_random_images_have_no_message(seed):
    with pytest.raises(ValueError, match="No hidden message found"):
        stego.reveal(noise_png(seed=seed))


def test_length_header_larger_than_capacity():
    fake = embed_raw(noise_png(), (5000).to_bytes(4, "big"))          # capacity is only 1148
    with pytest.raises(ValueError, match="No hidden message found"):
        stego.reveal(fake)


def test_invalid_utf8_payload():
    fake = embed_raw(noise_png(), (3).to_bytes(4, "big") + b"\xff\xfe\xfd")
    with pytest.raises(ValueError, match="No hidden message found"):
        stego.reveal(fake)


def test_control_characters_are_not_a_message():
    fake = embed_raw(noise_png(), (3).to_bytes(4, "big") + b"\x01\x02\x03")
    with pytest.raises(ValueError, match="No hidden message found"):
        stego.reveal(fake)


# --- Colour modes ----------------------------------------------------------------

def test_palette_image_is_converted_to_rgb():
    palette = Image.new("P", (60, 40))
    palette.putpalette([i % 256 for i in range(768)])
    palette.putdata([i % 256 for i in range(60 * 40)])
    result = stego.hide(png_bytes(palette), MESSAGE)
    assert open_png(result["png"]).mode == "RGB"
    assert stego.reveal(result["png"])["message"] == MESSAGE


def test_greyscale_image_is_converted_to_rgb():
    result = stego.hide(noise_png(channels=1), MESSAGE)
    assert open_png(result["png"]).mode == "RGB"
    assert stego.reveal(result["png"])["message"] == MESSAGE


def test_rgba_alpha_channel_is_untouched():
    original = noise_png(64, 48, channels=4, seed=7)
    result = stego.hide(original, MESSAGE)
    before, after = np.array(open_png(original)), np.array(open_png(result["png"]))
    assert open_png(result["png"]).mode == "RGBA"
    assert np.array_equal(before[..., 3], after[..., 3])              # alpha byte-for-byte identical
    assert stego.image_info(original)["has_alpha"] is True
    assert stego.reveal(result["png"])["message"] == MESSAGE


def test_greyscale_with_alpha_keeps_its_alpha():
    rng = np.random.default_rng(3)
    la = Image.fromarray(rng.integers(0, 256, (40, 40, 2), dtype=np.uint8), mode="LA")
    result = stego.hide(png_bytes(la), "hello")
    after = np.array(open_png(result["png"]))
    assert after.shape[2] == 4 and np.array_equal(after[..., 3], np.array(la)[..., 1])
