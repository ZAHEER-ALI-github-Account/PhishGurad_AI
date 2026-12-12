"""Tests for Shannon entropy (Lab 09)."""

import math
import os

import pytest

from app.crypto.analysis import entropy


def test_single_repeated_byte_is_zero():
    value = entropy.shannon(b"AAAA")
    assert value == 0
    assert math.copysign(1, value) == 1   # +0.0, never −0.0


def test_empty_data_is_zero():
    assert entropy.shannon(b"") == 0


@pytest.mark.parametrize("data, expected", [(b"AB", 1.0), (b"AABB", 1.0), (b"ABCD", 2.0),
                                            (bytes(range(256)), 8.0)])
def test_known_values(data, expected):
    assert entropy.shannon(data) == pytest.approx(expected)


def test_random_bytes_are_close_to_8():
    assert entropy.shannon(os.urandom(4096)) > 7.5


def test_english_text_is_much_lower_than_random():
    text = (
        "Malware is often packed or encrypted so that antivirus signatures cannot "
        "recognise it, which makes its bytes look random."
    ).encode("utf-8")
    assert 3.5 < entropy.shannon(text) < 5


def test_result_is_always_between_0_and_8():
    for data in (b"x", b"hello world", os.urandom(100), bytes(1000), os.urandom(70_000)):
        assert 0 <= entropy.shannon(data) <= entropy.MAX_ENTROPY


def test_accepts_bytearray_and_memoryview():
    assert entropy.shannon(bytearray(b"ABCD")) == pytest.approx(2.0)
    assert entropy.shannon(memoryview(b"ABCD")) == pytest.approx(2.0)


def test_text_must_be_encoded_first():
    with pytest.raises(TypeError):
        entropy.shannon("AAAA")
