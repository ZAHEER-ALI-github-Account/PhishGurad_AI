"""Tests for the Rail Fence cipher (Lab 04 extension)."""

import random
import string

import pytest

from app.crypto.classical import rail_fence

PLAIN = "WEAREDISCOVEREDFLEEATONCE"
CIPHER = "WECRLTEERDSOEEFEAOCAIVDEN"


def _step(steps, title):
    return next(s for s in steps if s["title"] == title)


def test_vector_encrypt():
    assert rail_fence.encrypt(PLAIN, rails=3) == CIPHER


def test_vector_decrypt():
    assert rail_fence.decrypt(CIPHER, rails=3) == PLAIN


def test_two_rails_alternate_characters():
    assert rail_fence.encrypt("ABCDEF", rails=2) == "ACEBDF"


def test_spaces_and_punctuation_are_kept():
    text = "We are discovered, flee at once!"
    encrypted = rail_fence.encrypt(text, rails=4)
    assert sorted(encrypted) == sorted(text)
    assert rail_fence.decrypt(encrypted, rails=4) == text


def test_more_rails_than_characters():
    assert rail_fence.encrypt("HI", rails=5) == "HI"
    assert rail_fence.decrypt("HI", rails=5) == "HI"


def test_empty_text():
    assert rail_fence.encrypt("", rails=3) == ""
    assert rail_fence.decrypt("", rails=3) == ""


@pytest.mark.parametrize("bad_rails", [1, 0, 11, -3, 2.0, "3", True, None])
def test_invalid_rails_rejected(bad_rails):
    with pytest.raises(ValueError):
        rail_fence.encrypt("HELLO", rails=bad_rails)
    with pytest.raises(ValueError):
        rail_fence.decrypt("HELLO", rails=bad_rails)


def test_round_trip_50_random_strings_all_rail_counts():
    rng = random.Random(9)
    for _ in range(50):
        text = "".join(rng.choice(string.printable) for _ in range(rng.randint(1, 80)))
        for rails in range(2, 11):
            assert rail_fence.decrypt(rail_fence.encrypt(text, rails=rails), rails=rails) == text


def test_explain_encrypt_zigzag_grid():
    steps = rail_fence.explain("WEAREDISCOVERED", "encrypt", rails=3)
    for s in steps:
        assert set(s) == {"title", "detail", "data"}
    assert _step(steps, "Zig-zag pattern")["data"]["pattern"][:5] == [0, 1, 2, 1, 0]

    grid = _step(steps, "Zig-zag grid")["data"]
    assert len(grid) == 3
    assert all(len(row) == 15 for row in grid)
    assert grid[0][:5] == ["W", None, None, None, "E"]
    assert grid[1][:5] == [None, "E", None, "R", None]
    assert grid[2][:5] == [None, None, "A", None, None]

    rails = _step(steps, "Read rail by rail")["data"]
    assert [r["text"] for r in rails] == ["WECR", "ERDSOEE", "AIVD"]
    assert _step(steps, "Result")["data"] == {"output": "WECRERDSOEEAIVD"}
    assert "Educational — not secure" in steps[-1]["detail"]


def test_explain_decrypt_rebuilds_rail_lengths():
    steps = rail_fence.explain(CIPHER, "decrypt", rails=3)
    lengths = _step(steps, "Rail lengths")["data"]
    assert [r["length"] for r in lengths] == [7, 12, 6]
    pieces = _step(steps, "Cut the ciphertext into rails")["data"]
    assert [p["text"] for p in pieces] == ["WECRLTE", "ERDSOEEFEAOC", "AIVDEN"]
    assert _step(steps, "Result")["data"] == {"output": PLAIN}


def test_explain_rejects_bad_mode():
    with pytest.raises(ValueError):
        rail_fence.explain("HELLO", "scramble", rails=3)
