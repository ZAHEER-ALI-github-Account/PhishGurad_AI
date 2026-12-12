"""Tests for the Reverse cipher (Lab 04)."""

import random
import string

import pytest

from app.crypto.classical import reverse


def test_vector_encrypt():
    assert reverse.encrypt("HELLO") == "OLLEH"


def test_vector_decrypt():
    assert reverse.decrypt("OLLEH") == "HELLO"


def test_every_character_is_kept():
    assert reverse.encrypt("Hi, Lab 04!") == "!40 baL ,iH"


def test_empty_text():
    assert reverse.encrypt("") == ""
    assert reverse.decrypt("") == ""


def test_round_trip_50_random_strings():
    rng = random.Random(4)
    for _ in range(50):
        text = "".join(rng.choice(string.printable) for _ in range(rng.randint(0, 80)))
        assert reverse.decrypt(reverse.encrypt(text)) == text


def test_explain_shows_index_mapping():
    steps = reverse.explain("ABC", "encrypt")
    for s in steps:
        assert set(s) == {"title", "detail", "data"}
    mapping = next(s for s in steps if s["title"] == "Index mapping")["data"]
    assert mapping == [
        {"char": "A", "from": 0, "to": 2},
        {"char": "B", "from": 1, "to": 1},
        {"char": "C", "from": 2, "to": 0},
    ]
    result = next(s for s in steps if s["title"] == "Result")["data"]
    assert result == {"output": "CBA"}


def test_explain_has_security_note():
    detail = reverse.explain("HELLO", "decrypt")[-1]["detail"]
    assert "Kerckhoffs" in detail
    assert "Educational — not secure" in detail


def test_explain_rejects_unknown_mode():
    with pytest.raises(ValueError):
        reverse.explain("HELLO", "scramble")
