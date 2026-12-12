"""Tests for the Playfair cipher (Lab 06)."""

import random
import string

import pytest

from app.crypto.classical import playfair

VECTORS = [
    # (plaintext, key, ciphertext, prepared plaintext)
    ("INSTRUMENTS", "MONARCHY", "GATLMZCLRQXA", "INSTRUMENTSX"),
    (
        "HIDETHEGOLDINTHETREESTUMP",
        "PLAYFAIREXAMPLE",
        "BMODZBXDNABEKUDMUIXMMOUVIF",
        "HIDETHEGOLDINTHETREXESTUMP",
    ),
]


# --- Key square --------------------------------------------------------------

def test_key_square_monarchy():
    assert playfair.key_square("MONARCHY") == [
        ["M", "O", "N", "A", "R"],
        ["C", "H", "Y", "B", "D"],
        ["E", "F", "G", "I", "K"],
        ["L", "P", "Q", "S", "T"],
        ["U", "V", "W", "X", "Z"],
    ]


def test_key_square_is_case_insensitive_and_ignores_non_letters():
    assert playfair.key_square("monarchy 2024!") == playfair.key_square("MONARCHY")


def test_key_square_merges_j_into_i():
    square = playfair.key_square("JAM")
    letters = [letter for row in square for letter in row]
    assert square[0][:3] == ["I", "A", "M"]
    assert "J" not in letters
    assert len(letters) == len(set(letters)) == 25


@pytest.mark.parametrize("bad_key", ["", "   ", "1234!"])
def test_key_without_letters_rejected(bad_key):
    with pytest.raises(ValueError):
        playfair.key_square(bad_key)
    with pytest.raises(ValueError):
        playfair.encrypt("HELLO", key=bad_key)


# --- Preparing digraphs ------------------------------------------------------

def test_prepare_balloon():
    assert playfair.prepare("BALLOON") == ["BA", "LX", "LO", "ON"]


def test_prepare_pads_odd_length_with_x():
    assert playfair.prepare("CAT") == ["CA", "TX"]


def test_prepare_letters_only_uppercase_and_j_to_i():
    assert playfair.prepare("Jam, 2 jars!") == ["IA", "MI", "AR", "SX"]


def test_prepare_uses_q_when_the_letter_is_x():
    assert playfair.prepare("XX") == ["XQ", "XQ"]
    assert playfair.prepare("BOX") == ["BO", "XQ"]


# --- Encryption / decryption -------------------------------------------------

@pytest.mark.parametrize("plaintext, key, ciphertext, prepared", VECTORS)
def test_vector_encrypt(plaintext, key, ciphertext, prepared):
    assert playfair.encrypt(plaintext, key=key) == ciphertext


@pytest.mark.parametrize("plaintext, key, ciphertext, prepared", VECTORS)
def test_vector_decrypt_gives_prepared_plaintext(plaintext, key, ciphertext, prepared):
    assert playfair.decrypt(ciphertext, key=key) == prepared
    assert prepared == "".join(playfair.prepare(plaintext))


def test_encrypt_ignores_case_and_spaces():
    assert playfair.encrypt("instru ments", key="monarchy") == "GATLMZCLRQXA"


def test_decrypt_rejects_odd_number_of_letters():
    with pytest.raises(ValueError):
        playfair.decrypt("GAT", key="MONARCHY")


@pytest.mark.parametrize("func", [playfair.encrypt, playfair.decrypt])
def test_text_without_letters_rejected(func):
    with pytest.raises(ValueError):
        func("123 !?", key="MONARCHY")


def test_round_trip_50_random_strings():
    rng = random.Random(6)
    for _ in range(50):
        text = "".join(rng.choice(string.ascii_uppercase) for _ in range(rng.randint(1, 60)))
        key = "".join(rng.choice(string.ascii_uppercase) for _ in range(rng.randint(1, 12)))
        assert playfair.decrypt(playfair.encrypt(text, key=key), key=key) == "".join(
            playfair.prepare(text)
        )


# --- Cleaning decrypted text -------------------------------------------------

@pytest.mark.parametrize("plaintext, key, ciphertext, prepared", VECTORS)
def test_clean_decrypted_restores_vector_plaintext(plaintext, key, ciphertext, prepared):
    assert playfair.clean_decrypted(playfair.decrypt(ciphertext, key=key)) == plaintext


@pytest.mark.parametrize(
    "raw, cleaned",
    [("BALXLOON", "BALLOON"), ("LXLX", "LL"), ("BOXQ", "BOX"), ("XQXQ", "XX")],
)
def test_clean_decrypted_removes_fillers(raw, cleaned):
    assert playfair.clean_decrypted(raw) == cleaned


# --- Explanation -------------------------------------------------------------

def test_explain_encrypt_lists_each_digraph_with_its_rule():
    steps = playfair.explain("INSTRUMENTS", "encrypt", key="MONARCHY")
    for s in steps:
        assert set(s) == {"title", "detail", "data"}

    assert steps[0]["title"] == "Key square"
    assert steps[0]["data"][0] == ["M", "O", "N", "A", "R"]
    assert steps[1]["data"] == ["IN", "ST", "RU", "ME", "NT", "SX"]

    pair_steps = [s["data"] for s in steps if s["title"].startswith("Pair ")]
    assert [(p["pair"], p["rule"], p["result"]) for p in pair_steps] == [
        ("IN", "rectangle", "GA"),
        ("ST", "row", "TL"),
        ("RU", "rectangle", "MZ"),
        ("ME", "column", "CL"),
        ("NT", "rectangle", "RQ"),
        ("SX", "column", "XA"),
    ]
    assert pair_steps[0]["positions"] == [
        {"letter": "I", "row": 2, "col": 3},
        {"letter": "N", "row": 0, "col": 2},
    ]

    result = next(s for s in steps if s["title"] == "Result")["data"]
    assert result == {"output": "GATLMZCLRQXA"}
    assert "Educational — not secure" in steps[-1]["detail"]


def test_explain_decrypt_gives_raw_and_cleaned_output():
    steps = playfair.explain("GATLMZCLRQXA", "decrypt", key="MONARCHY")
    result = next(s for s in steps if s["title"] == "Result")["data"]
    assert result == {"output": "INSTRUMENTSX", "cleaned": "INSTRUMENTS"}
    pair_steps = [s["data"] for s in steps if s["title"].startswith("Pair ")]
    assert [p["rule"] for p in pair_steps] == [
        "rectangle", "row", "rectangle", "column", "rectangle", "column",
    ]


def test_explain_rejects_unknown_mode():
    with pytest.raises(ValueError):
        playfair.explain("HELLO", "scramble", key="MONARCHY")
