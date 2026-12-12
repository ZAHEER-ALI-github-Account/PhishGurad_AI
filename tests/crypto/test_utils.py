"""Tests for the shared crypto helpers in app.crypto.utils."""

import pytest

from app.crypto import utils


def test_alphabet():
    assert utils.ALPHABET == "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    assert utils.ALPHABET_SIZE == 26


@pytest.mark.parametrize(
    "ch, k, expected",
    [("A", 3, "D"), ("X", 3, "A"), ("a", 1, "b"), ("z", 1, "a"), ("D", -3, "A"),
     ("A", -1, "Z"), ("M", 26, "M"), (" ", 5, " "), ("7", 5, "7"), ("é", 5, "é")],
)
def test_shift_letter(ch, k, expected):
    assert utils.shift_letter(ch, k) == expected


def test_map_letters_keeps_case_and_non_letters():
    assert utils.map_letters("Hello, World! é", lambda x: 25 - x) == "Svool, Dliow! é"
    assert utils.map_letters("xyz", lambda x: x + 3) == "abc"   # result is taken mod 26


def test_letters_only():
    assert utils.letters_only("Hello, World! 123 é") == "HELLOWORLD"
    assert utils.letters_only("") == ""


@pytest.mark.parametrize("a, b, expected", [(48, 18, 6), (17, 5, 1), (26, 13, 13), (0, 7, 7)])
def test_gcd(a, b, expected):
    assert utils.gcd(a, b) == expected


def test_extended_gcd_satisfies_bezout_identity():
    for a, b in [(5, 26), (240, 46), (17, 3120)]:
        g, x, y = utils.extended_gcd(a, b)
        assert g == utils.gcd(a, b)
        assert a * x + b * y == g


@pytest.mark.parametrize("a, m, expected", [(5, 26, 21), (3, 26, 9), (17, 3120, 2753), (31, 26, 21)])
def test_mod_inverse(a, m, expected):
    inverse = utils.mod_inverse(a, m)
    assert inverse == expected
    assert (a * inverse) % m == 1


def test_mod_inverse_every_valid_affine_key():
    for a in (1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25):
        assert (a * utils.mod_inverse(a, 26)) % 26 == 1


@pytest.mark.parametrize("a, m", [(13, 26), (2, 26), (0, 26), (5, 1)])
def test_mod_inverse_missing_raises(a, m):
    with pytest.raises(ValueError):
        utils.mod_inverse(a, m)


def test_check_mode():
    assert utils.check_mode(" Encrypt ") == "encrypt"
    assert utils.check_mode("decrypt") == "decrypt"
    with pytest.raises(ValueError):
        utils.check_mode("hash")


def test_step_shape():
    assert utils.step("T", "D") == {"title": "T", "detail": "D", "data": None}
