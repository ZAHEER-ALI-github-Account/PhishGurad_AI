"""Tests for letter-frequency analysis (used by the Caesar attacks, Lab 05)."""

import pytest

from app.crypto.analysis import frequency
from app.crypto.classical import caesar
from app.crypto.utils import ALPHABET

ENGLISH = "Frequency analysis breaks simple substitution ciphers like the Caesar cipher."


def test_english_table_covers_alphabet_and_sums_to_100():
    assert list(frequency.ENGLISH_FREQUENCIES) == list(ALPHABET)
    assert sum(frequency.ENGLISH_FREQUENCIES.values()) == pytest.approx(100, abs=0.01)
    assert max(frequency.ENGLISH_FREQUENCIES, key=frequency.ENGLISH_FREQUENCIES.get) == "E"


def test_letter_counts_case_insensitive_and_letters_only():
    counts = frequency.letter_counts("Hello, World! 123")
    assert set(counts) == set(ALPHABET)
    assert counts["L"] == 3
    assert counts["O"] == 2
    assert counts["H"] == counts["E"] == counts["W"] == counts["R"] == counts["D"] == 1
    assert sum(counts.values()) == 10


def test_letter_counts_empty_text():
    assert sum(frequency.letter_counts("").values()) == 0


def test_chi_squared_lower_for_english_than_for_ciphertext():
    english_score = frequency.chi_squared(ENGLISH)
    for shift in (1, 3, 13):
        assert english_score < frequency.chi_squared(caesar.encrypt(ENGLISH, shift))


def test_chi_squared_is_zero_or_more():
    assert frequency.chi_squared("E") > 0
    assert frequency.chi_squared(ENGLISH) >= 0


def test_chi_squared_needs_letters():
    with pytest.raises(ValueError):
        frequency.chi_squared("123 !?")


def test_index_of_coincidence_extremes():
    assert frequency.index_of_coincidence("AAAA") == 1.0
    assert frequency.index_of_coincidence(ALPHABET) == 0.0
    # AABB: pairs that match = 2·1 + 2·1 = 4 out of 4·3 = 12.
    assert frequency.index_of_coincidence("a a b b") == pytest.approx(4 / 12)


def test_index_of_coincidence_english_vs_random():
    english = (
        "Confidentiality means that only the right people can read the data, integrity means "
        "that nobody changed it, and availability means it is there when people need it."
    )
    assert frequency.index_of_coincidence(english) > 0.055
    assert frequency.RANDOM_IC == pytest.approx(1 / 26)
    assert frequency.ENGLISH_IC > frequency.RANDOM_IC


def test_index_of_coincidence_needs_two_letters():
    with pytest.raises(ValueError):
        frequency.index_of_coincidence("A")
