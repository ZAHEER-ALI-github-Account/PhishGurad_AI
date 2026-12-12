"""Tests for the Atbash cipher (Lab 04 extension)."""

import random
import string

import pytest

from app.crypto.classical import atbash
from app.crypto.utils import ALPHABET


def _step(steps, title):
    return next(s for s in steps if s["title"] == title)


def test_vector_encrypt():
    assert atbash.encrypt("HELLO") == "SVOOL"


def test_vector_decrypt():
    assert atbash.decrypt("SVOOL") == "HELLO"


def test_full_alphabet_is_mirrored():
    assert atbash.encrypt(ALPHABET) == "ZYXWVUTSRQPONMLKJIHGFEDCBA"


def test_case_and_punctuation_preserved():
    assert atbash.encrypt("Hello, World! 123") == "Svool, Dliow! 123"


def test_encrypt_equals_decrypt_and_round_trip_50_random_strings():
    rng = random.Random(11)
    for _ in range(50):
        text = "".join(rng.choice(string.printable) for _ in range(rng.randint(0, 80)))
        assert atbash.encrypt(text) == atbash.decrypt(text)
        assert atbash.decrypt(atbash.encrypt(text)) == text


def test_explain():
    steps = atbash.explain("Hi!", "encrypt")
    for s in steps:
        assert set(s) == {"title", "detail", "data"}
    alphabets = _step(steps, "Mirrored alphabet")["data"]
    assert alphabets["mirrored"] == ALPHABET[::-1]
    mapping = _step(steps, "Letter-by-letter mapping")["data"]
    assert mapping == [
        {"from": "H", "x": 7, "calculation": "25 − 7 = 18", "to": "S"},
        {"from": "i", "x": 8, "calculation": "25 − 8 = 17", "to": "r"},
    ]
    assert _step(steps, "Result")["data"] == {"output": "Sr!"}
    assert "Educational — not secure" in steps[-1]["detail"]


def test_explain_rejects_bad_mode():
    with pytest.raises(ValueError):
        atbash.explain("HELLO", "scramble")
