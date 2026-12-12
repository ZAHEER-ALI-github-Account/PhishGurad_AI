"""Tests for Base64 / Hex / Binary encoding (Lab 04 — encoding is not encryption)."""

import random

import pytest

from app.crypto.modern import encoding

NOTE = "Encoding is NOT encryption — anyone can reverse it without a key."

SAMPLES = [
    "",
    "Hello",
    "Hello, World! 123",
    "سلام دنیا",                      # Urdu
    "🔐 PhishGuard AI 🛡️",           # emoji
    "Mixed: abc سلام 🔑 \n\t tabs",
]


# --- Known values ------------------------------------------------------------

def test_base64_vector():
    assert encoding.to_base64("Hello") == "SGVsbG8="
    assert encoding.from_base64("SGVsbG8=") == "Hello"


def test_hex_vector():
    assert encoding.to_hex("Hello") == "48656c6c6f"
    assert encoding.from_hex("48656c6c6f") == "Hello"
    assert encoding.from_hex("48 65 6C 6C 6F") == "Hello"


def test_binary_vector():
    assert encoding.to_binary("Hi") == "01001000 01101001"
    assert encoding.from_binary("01001000 01101001") == "Hi"
    assert encoding.from_binary("0100100001101001") == "Hi"


def test_urdu_uses_utf8_bytes():
    # Each Urdu letter is 2 bytes in UTF-8, so "سلام" (4 letters) is 8 bytes = 16 hex digits.
    assert encoding.to_hex("سلام") == "d8b3d984d8a7d985"


# --- Round trips -------------------------------------------------------------

@pytest.mark.parametrize("fmt", encoding.FORMATS)
@pytest.mark.parametrize("text", SAMPLES)
def test_round_trip_including_urdu_and_emoji(fmt, text):
    encoded = encoding.encode(text, fmt)["output"]
    assert encoding.decode(encoded, fmt)["output"] == text


@pytest.mark.parametrize("fmt", encoding.FORMATS)
def test_round_trip_50_random_unicode_strings(fmt):
    rng = random.Random(12)
    pool = "abcXYZ019 !?" + "سلامدنیا" + "éñü" + "🔐🛡️😀"
    for _ in range(50):
        text = "".join(rng.choice(pool) for _ in range(rng.randint(0, 40)))
        assert encoding.decode(encoding.encode(text, fmt)["output"], fmt)["output"] == text


# --- Response shape and the note ---------------------------------------------

@pytest.mark.parametrize("fmt", encoding.FORMATS)
def test_every_response_includes_the_note(fmt):
    encoded = encoding.encode("Hello", fmt)
    decoded = encoding.decode(encoded["output"], fmt)
    assert encoded["note"] == decoded["note"] == NOTE
    assert encoded["mode"] == "encode" and decoded["mode"] == "decode"
    assert encoded["format"] == decoded["format"] == fmt


def test_format_name_is_case_insensitive():
    assert encoding.encode("Hello", "Base64")["output"] == "SGVsbG8="


@pytest.mark.parametrize("bad_fmt", ["rot13", "", "base32"])
def test_unknown_format_rejected(bad_fmt):
    with pytest.raises(ValueError):
        encoding.encode("Hello", bad_fmt)
    with pytest.raises(ValueError):
        encoding.decode("SGVsbG8=", bad_fmt)


# --- Invalid input -----------------------------------------------------------

@pytest.mark.parametrize("bad", ["SGVsbG8", "SGV$bG8=", "!!!!"])
def test_invalid_base64_rejected(bad):
    with pytest.raises(ValueError):
        encoding.from_base64(bad)


@pytest.mark.parametrize("bad", ["zz", "abc", "48 65 6"])
def test_invalid_hex_rejected(bad):
    with pytest.raises(ValueError):
        encoding.from_hex(bad)


@pytest.mark.parametrize("bad", ["0102", "0101", "01001000 0110100"])
def test_invalid_binary_rejected(bad):
    with pytest.raises(ValueError):
        encoding.from_binary(bad)


def test_bytes_that_are_not_utf8_rejected():
    with pytest.raises(ValueError):
        encoding.from_hex("ff")
