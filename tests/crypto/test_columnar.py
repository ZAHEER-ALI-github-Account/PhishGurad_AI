"""Tests for the columnar transposition cipher (Lab 04 extension)."""

import random
import string

import pytest

from app.crypto.classical import columnar

PLAIN = "WEAREDISCOVEREDFLEEATONCE"
CIPHER = "EVLNXACDTXESEAXROFOXDEECXWIREE"


def _step(steps, title):
    return next(s for s in steps if s["title"] == title)


def test_column_order_alphabetical():
    assert columnar.column_order("ZEBRAS") == [4, 2, 1, 3, 5, 0]


def test_column_order_ties_left_to_right():
    # Two E's: the left one (column 1) is read before the right one (column 3).
    assert columnar.column_order("KEEP") == [1, 2, 0, 3]


def test_column_order_case_insensitive():
    assert columnar.column_order("zebras") == columnar.column_order("ZEBRAS")


def test_vector_encrypt_pads_with_x():
    assert columnar.encrypt(PLAIN, key="ZEBRAS") == CIPHER


def test_vector_decrypt_keeps_padding():
    assert columnar.decrypt(CIPHER, key="ZEBRAS") == PLAIN + "XXXXX"


def test_remove_padding():
    assert columnar.remove_padding(PLAIN + "XXXXX", key="ZEBRAS") == PLAIN
    # At most key length − 1 X's can be padding.
    assert columnar.remove_padding("ABXXXXXX", key="ABC") == "ABXXXX"


def test_no_padding_when_text_fills_grid():
    assert columnar.encrypt("ABCDEF", key="BA") == "BDFACE"
    assert columnar.decrypt("BDFACE", key="BA") == "ABCDEF"


@pytest.mark.parametrize("bad_key", ["", "   ", "A", "ZEB RAS", "K3Y", 42, None])
def test_invalid_key_rejected(bad_key):
    with pytest.raises(ValueError):
        columnar.encrypt("HELLO", key=bad_key)
    with pytest.raises(ValueError):
        columnar.decrypt("HELLOX", key=bad_key)


def test_decrypt_rejects_incomplete_grid():
    with pytest.raises(ValueError):
        columnar.decrypt("ABCDE", key="ZEBRAS")


def test_round_trip_50_random_strings():
    rng = random.Random(10)
    for _ in range(50):
        text = "".join(rng.choice(string.printable) for _ in range(rng.randint(1, 80)))
        key = "".join(rng.choice(string.ascii_uppercase) for _ in range(rng.randint(2, 10)))
        padding = "X" * (-len(text) % len(key))
        assert columnar.decrypt(columnar.encrypt(text, key=key), key=key) == text + padding


def test_explain_encrypt():
    steps = columnar.explain(PLAIN, "encrypt", key="ZEBRAS")
    for s in steps:
        assert set(s) == {"title", "detail", "data"}

    order = _step(steps, "Key order")["data"]
    assert [o["rank"] for o in order] == [6, 3, 2, 4, 1, 5]

    grid = _step(steps, "Fill the grid row by row")["data"]
    assert grid["ranks"] == [6, 3, 2, 4, 1, 5]
    assert grid["rows"][0] == list("WEARED")
    assert grid["rows"][-1] == list("EXXXXX")

    read = _step(steps, "Read the columns in key order")["data"]
    assert [(r["letter"], r["text"]) for r in read][:2] == [("A", "EVLNX"), ("B", "ACDTX")]
    assert _step(steps, "Result")["data"] == {"output": CIPHER}
    assert "Educational — not secure" in steps[-1]["detail"]


def test_explain_decrypt_gives_raw_and_cleaned_output():
    steps = columnar.explain(CIPHER, "decrypt", key="ZEBRAS")
    assert _step(steps, "Result")["data"] == {"output": PLAIN + "XXXXX", "cleaned": PLAIN}
    assert _step(steps, "Read the grid row by row")["data"]["rows"][0] == list("WEARED")


def test_explain_rejects_bad_mode():
    with pytest.raises(ValueError):
        columnar.explain("HELLO", "scramble", key="ZEBRAS")
