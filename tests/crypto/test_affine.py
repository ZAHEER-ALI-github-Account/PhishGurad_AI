"""Tests for the Affine cipher (Lab 04 extension)."""

import random
import string

import pytest

from app.crypto.classical import affine

VALID_A = (1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25)


def _step(steps, title):
    return next(s for s in steps if s["title"] == title)


def test_valid_a_values():
    assert affine.VALID_A == VALID_A


def test_vector_encrypt():
    assert affine.encrypt("AFFINECIPHER", a=5, b=8) == "IHHWVCSWFRCP"


def test_vector_decrypt():
    assert affine.decrypt("IHHWVCSWFRCP", a=5, b=8) == "AFFINECIPHER"


def test_case_and_punctuation_preserved():
    encrypted = affine.encrypt("Affine, cipher!", a=5, b=8)
    assert encrypted == "Ihhwvc, swfrcp!"
    assert affine.decrypt(encrypted, a=5, b=8) == "Affine, cipher!"


def test_a_equal_1_is_a_caesar_shift():
    assert affine.encrypt("HELLO", a=1, b=3) == "KHOOR"


@pytest.mark.parametrize("bad_a", [13, 2, 0, 26, 27, -1])
def test_a_not_coprime_with_26_rejected_with_valid_list(bad_a):
    with pytest.raises(ValueError) as error:
        affine.encrypt("HELLO", a=bad_a, b=8)
    assert "1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25" in str(error.value)
    with pytest.raises(ValueError):
        affine.decrypt("HELLO", a=bad_a, b=8)


@pytest.mark.parametrize("bad_b", [-1, 26, 100])
def test_b_out_of_range_rejected(bad_b):
    with pytest.raises(ValueError):
        affine.encrypt("HELLO", a=5, b=bad_b)


@pytest.mark.parametrize("a, b", [("5", 8), (5.0, 8), (True, 8), (5, None), (5, 8.5)])
def test_non_integer_key_rejected(a, b):
    with pytest.raises(ValueError):
        affine.encrypt("HELLO", a=a, b=b)


def test_round_trip_50_random_strings_all_valid_keys():
    rng = random.Random(8)
    alphabet = string.ascii_letters + " ,.!?0123456789"
    samples = ["".join(rng.choice(alphabet) for _ in range(rng.randint(1, 60))) for _ in range(50)]
    for text in samples:
        for a in VALID_A:
            for b in range(26):
                assert affine.decrypt(affine.encrypt(text, a=a, b=b), a=a, b=b) == text


@pytest.mark.parametrize("a, inverse", [(1, 1), (5, 21), (7, 15), (25, 25)])
def test_explain_modular_inverse_working(a, inverse):
    steps = affine.explain("HELLO", "encrypt", a=a, b=3)
    working = _step(steps, "Modular inverse")
    assert working["data"]["a_inverse"] == inverse
    table = working["data"]["table"]
    assert table[0]["r"] == 26 and table[1]["r"] == a
    assert table[-1]["r"] == 1
    for row in table:
        # Every row of the extended Euclid table keeps r ≡ a·x (mod 26).
        assert row["r"] % 26 == (a * row["x"]) % 26
    assert f"{a} × {inverse}" in working["detail"]


def test_explain_mapping():
    steps = affine.explain("AF", "encrypt", a=5, b=8)
    for s in steps:
        assert set(s) == {"title", "detail", "data"}
    mapping = _step(steps, "Letter-by-letter mapping")["data"]
    assert mapping == [
        {"from": "A", "x": 0, "calculation": "(5·0 + 8) mod 26 = 8", "to": "I"},
        {"from": "F", "x": 5, "calculation": "(5·5 + 8) mod 26 = 7", "to": "H"},
    ]
    assert "Educational — not secure" in steps[-1]["detail"]


def test_explain_decrypt():
    steps = affine.explain("IH", "decrypt", a=5, b=8)
    mapping = _step(steps, "Letter-by-letter mapping")["data"]
    assert mapping[0]["calculation"] == "21·(8 − 8) mod 26 = 0"
    assert _step(steps, "Result")["data"] == {"output": "AF"}


def test_explain_rejects_bad_mode_and_key():
    with pytest.raises(ValueError):
        affine.explain("HELLO", "scramble", a=5, b=8)
    with pytest.raises(ValueError):
        affine.explain("HELLO", "encrypt", a=13, b=8)
