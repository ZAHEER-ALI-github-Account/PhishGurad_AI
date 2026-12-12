"""Tests for the Caesar cipher and its attacks (Lab 05)."""

import random
import string

import pytest

from app.crypto.classical import caesar
from app.crypto.utils import ALPHABET

SENTENCE = (
    "Information security protects the confidentiality, integrity "
    "and availability of our data."
)


def _step(steps, title):
    return next(s for s in steps if s["title"] == title)


# --- Encryption / decryption -------------------------------------------------

def test_vector_encrypt():
    assert caesar.encrypt("HELLO", shift=3) == "KHOOR"


def test_vector_decrypt():
    assert caesar.decrypt("KHOOR", shift=3) == "HELLO"


def test_case_and_punctuation_preserved():
    assert caesar.encrypt("Hello, World!", shift=3) == "Khoor, Zruog!"
    assert caesar.decrypt("Khoor, Zruog!", shift=3) == "Hello, World!"


def test_wraps_around_end_of_alphabet():
    assert caesar.encrypt("xyz XYZ", shift=3) == "abc ABC"
    assert caesar.decrypt("abc ABC", shift=3) == "xyz XYZ"


def test_digits_and_non_ascii_unchanged():
    assert caesar.encrypt("Lab 05: café", shift=1) == "Mbc 05: dbgé"


@pytest.mark.parametrize("bad_shift", [0, 26, -1, 100])
def test_out_of_range_shift_rejected(bad_shift):
    with pytest.raises(ValueError):
        caesar.encrypt("HELLO", shift=bad_shift)
    with pytest.raises(ValueError):
        caesar.decrypt("HELLO", shift=bad_shift)


@pytest.mark.parametrize("bad_shift", [3.0, "3", True, None])
def test_non_integer_shift_rejected(bad_shift):
    with pytest.raises(ValueError):
        caesar.encrypt("HELLO", shift=bad_shift)


def test_round_trip_50_random_strings_all_shifts():
    rng = random.Random(5)
    samples = [
        "".join(rng.choice(string.ascii_uppercase) for _ in range(rng.randint(1, 60)))
        for _ in range(50)
    ]
    for text in samples:
        for shift in range(1, 26):
            encrypted = caesar.encrypt(text, shift)
            assert encrypted != text
            assert caesar.decrypt(encrypted, shift) == text


# --- Attacks -----------------------------------------------------------------

def test_brute_force_lists_all_25_shifts_best_first():
    results = caesar.brute_force(caesar.encrypt(SENTENCE, 7))
    assert len(results) == 25
    assert all(set(r) == {"shift", "text", "score"} for r in results)
    assert sorted(r["shift"] for r in results) == list(range(1, 26))
    scores = [r["score"] for r in results]
    assert scores == sorted(scores)
    assert results[0]["shift"] == 7
    assert results[0]["text"] == SENTENCE


@pytest.mark.parametrize("shift", [1, 3, 7, 13, 19, 25])
def test_crack_recovers_shift_of_english_sentence(shift):
    result = caesar.crack(caesar.encrypt(SENTENCE, shift))
    assert result["shift"] == shift
    assert result["plaintext"] == SENTENCE
    assert 0.5 < result["confidence"] <= 1


@pytest.mark.parametrize("attack", [caesar.brute_force, caesar.crack])
def test_attacks_need_letters(attack):
    with pytest.raises(ValueError):
        attack("123 !?")


# --- Explanation -------------------------------------------------------------

def test_explain_encrypt():
    steps = caesar.explain("Hi!", "encrypt", shift=3)
    for s in steps:
        assert set(s) == {"title", "detail", "data"}

    assert _step(steps, "Formula")["data"]["formula"] == "E(x) = (x + 3) mod 26"

    alphabets = _step(steps, "Plain vs shifted alphabet")["data"]
    assert alphabets["plain"] == ALPHABET
    assert alphabets["shifted"] == "DEFGHIJKLMNOPQRSTUVWXYZABC"

    mapping = _step(steps, "Letter-by-letter mapping")["data"]
    assert mapping == [
        {"from": "H", "x": 7, "calculation": "(7 + 3) mod 26 = 10", "to": "K"},
        {"from": "i", "x": 8, "calculation": "(8 + 3) mod 26 = 11", "to": "l"},
    ]
    assert _step(steps, "Result")["data"] == {"output": "Kl!"}
    assert "Educational — not secure" in steps[-1]["detail"]


def test_explain_decrypt():
    steps = caesar.explain("KHOOR", "decrypt", shift=3)
    assert _step(steps, "Formula")["data"]["formula"] == "D(x) = (x − 3) mod 26"
    mapping = _step(steps, "Letter-by-letter mapping")["data"]
    assert mapping[0]["calculation"] == "(10 − 3) mod 26 = 7"
    assert "".join(m["to"] for m in mapping) == "HELLO"
    assert _step(steps, "Result")["data"] == {"output": "HELLO"}


def test_explain_rejects_bad_mode_and_shift():
    with pytest.raises(ValueError):
        caesar.explain("HELLO", "scramble", shift=3)
    with pytest.raises(ValueError):
        caesar.explain("HELLO", "encrypt", shift=0)
