"""Tests for the Vigenère cipher (Lab 04 extension)."""

import random
import string

import pytest

from app.crypto.classical import vigenere

PARAGRAPH = (
    "Information security is the practice of protecting information by reducing the risks that "
    "come from unauthorised access, use, disclosure, disruption, modification or destruction. Its "
    "three main goals are confidentiality, integrity and availability, often called the CIA triad. "
    "Confidentiality means that only the right people can read the data. Integrity means that the "
    "data has not been changed by anyone who was not allowed to change it. Availability means that "
    "the data and the systems that hold it are ready when people need them. Cryptography supports "
    "the first two goals: encryption keeps secrets hidden, while hashing and digital signatures "
    "reveal any change to a message. Classical ciphers such as the Caesar and Vigenere ciphers are "
    "useful for learning, but they are far too weak for real systems because the patterns of the "
    "language survive encryption."
)


def _step(steps, title):
    return next(s for s in steps if s["title"] == title)


def test_vector_encrypt():
    assert vigenere.encrypt("ATTACKATDAWN", key="LEMON") == "LXFOPVEFRNHR"


def test_vector_decrypt():
    assert vigenere.decrypt("LXFOPVEFRNHR", key="LEMON") == "ATTACKATDAWN"


def test_key_is_case_insensitive():
    assert vigenere.encrypt("ATTACKATDAWN", key="lemon") == "LXFOPVEFRNHR"


def test_case_preserved_and_key_skips_non_letters():
    # The key advances only on letters: "Attack at dawn!" uses the same key letters as ATTACKATDAWN.
    assert vigenere.encrypt("Attack at dawn!", key="LEMON") == "Lxfopv ef rnhr!"
    assert vigenere.decrypt("Lxfopv ef rnhr!", key="LEMON") == "Attack at dawn!"


@pytest.mark.parametrize("bad_key", ["", "   ", "LEM0N", "LE MON", "lemon!", 42, None])
def test_invalid_key_rejected(bad_key):
    with pytest.raises(ValueError):
        vigenere.encrypt("HELLO", key=bad_key)
    with pytest.raises(ValueError):
        vigenere.decrypt("HELLO", key=bad_key)


def test_round_trip_50_random_strings():
    rng = random.Random(7)
    alphabet = string.ascii_letters + " ,.!?0123456789"
    for _ in range(50):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 80)))
        key = "".join(rng.choice(string.ascii_uppercase) for _ in range(rng.randint(1, 10)))
        assert vigenere.decrypt(vigenere.encrypt(text, key=key), key=key) == text


def test_explain_letter_table():
    steps = vigenere.explain("ATTACK AT", "encrypt", key="LEMON")
    for s in steps:
        assert set(s) == {"title", "detail", "data"}
    assert _step(steps, "Key stream")["data"]["key_stream"] == "LEMONL EM"
    rows = _step(steps, "Letter table")["data"]
    assert rows[0] == {"plain": "A", "key": "L", "shift": 11, "cipher": "L"}
    assert rows[1] == {"plain": "T", "key": "E", "shift": 4, "cipher": "X"}
    assert len(rows) == 8
    assert _step(steps, "Result")["data"] == {"output": "LXFOPV EF"}
    assert "Educational — not secure" in steps[-1]["detail"]


def test_explain_decrypt_uses_same_columns():
    steps = vigenere.explain("LXFOPVEFRNHR", "decrypt", key="LEMON")
    rows = _step(steps, "Letter table")["data"]
    assert "".join(r["plain"] for r in rows) == "ATTACKATDAWN"
    assert "".join(r["cipher"] for r in rows) == "LXFOPVEFRNHR"
    assert _step(steps, "Formula")["data"]["formula"] == "P = (C − K) mod 26"


def test_explain_rejects_bad_mode():
    with pytest.raises(ValueError):
        vigenere.explain("HELLO", "scramble", key="LEMON")


@pytest.mark.parametrize("key", ["KEY", "LEMON", "CIPHERS", "SECURITY"])
def test_estimate_key_length_finds_real_length(key):
    result = vigenere.estimate_key_length(vigenere.encrypt(PARAGRAPH, key=key))
    assert result["length"] == len(key)
    assert [s["length"] for s in result["scores"]] == list(range(1, 17))
    # The real length's columns look like English; length 1 looks random.
    ic_by_length = {s["length"]: s["ic"] for s in result["scores"]}
    assert ic_by_length[len(key)] > 0.06
    assert ic_by_length[1] < 0.05


def test_estimate_key_length_needs_enough_letters():
    with pytest.raises(ValueError):
        vigenere.estimate_key_length("TOO SHORT")
