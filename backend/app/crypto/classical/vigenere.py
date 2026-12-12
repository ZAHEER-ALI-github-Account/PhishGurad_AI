"""
Vigenère cipher (Lab 04 extension — polyalphabetic substitution).

A Caesar cipher whose shift changes letter by letter, following a keyword.
The key is repeated under the message, and each key letter gives a shift
(A = 0, B = 1, ..., Z = 25):

    Encrypt:  C_i = (P_i + K_j) mod 26
    Decrypt:  P_i = (C_i − K_j) mod 26

    plain   A T T A C K A T D A W N
    key     L E M O N L E M O N L E
    cipher  L X F O P V E F R N H R

The key position j moves on only when a letter is processed, so spaces and
punctuation pass through unchanged and do not use up key letters. Case is
preserved.

Why it is not secure: the key repeats. Letters that are a key-length apart
are encrypted with the same Caesar shift, so once the key length is known
(Kasiski examination or the index of coincidence, see
``estimate_key_length``) each column falls to ordinary frequency analysis.
"""

from app.crypto.analysis.frequency import index_of_coincidence
from app.crypto.utils import (
    ALPHABET,
    EDUCATIONAL_LABEL,
    check_mode,
    is_letter,
    letters_only,
    shift_letter,
    step,
)

SECURITY_NOTE = (
    "The repeating key leaks its length (Kasiski / index of coincidence); then each "
    f"column falls to frequency analysis. {EDUCATIONAL_LABEL}."
)

#: Fewest letters estimate_key_length() will work with.
MIN_LETTERS_FOR_ESTIMATE = 20


def _clean_key(key: str) -> str:
    """Return the key in uppercase, or raise ValueError if it is not letters only."""
    if not isinstance(key, str):
        raise ValueError("Vigenère key must be a word made of letters A–Z.")
    cleaned = key.strip()
    if not cleaned:
        raise ValueError("Vigenère key cannot be empty — enter a word such as LEMON.")
    if not all(is_letter(ch) for ch in cleaned):
        raise ValueError("Vigenère key must contain letters A–Z only (no spaces, digits or symbols).")
    return cleaned.upper()


def _transform(text: str, key: str, direction: int) -> str:
    """Shift each letter by its key letter: +1 to encrypt, −1 to decrypt."""
    shifts = [ALPHABET.index(k) for k in key]
    result = []
    j = 0  # position in the key; advances only on letters
    for ch in text:
        if is_letter(ch):
            result.append(shift_letter(ch, direction * shifts[j % len(shifts)]))
            j += 1
        else:
            result.append(ch)
    return "".join(result)


def encrypt(text: str, key: str) -> str:
    """Encrypt ``text`` with C_i = (P_i + K_j) mod 26.

    >>> encrypt("ATTACKATDAWN", key="LEMON")
    'LXFOPVEFRNHR'

    Raises:
        ValueError: if the key is empty or contains anything other than letters.
    """
    return _transform(text, _clean_key(key), +1)


def decrypt(text: str, key: str) -> str:
    """Decrypt ``text`` with P_i = (C_i − K_j) mod 26.

    >>> decrypt("LXFOPVEFRNHR", key="LEMON")
    'ATTACKATDAWN'

    Raises:
        ValueError: if the key is empty or contains anything other than letters.
    """
    return _transform(text, _clean_key(key), -1)


def explain(text: str, mode: str, key: str) -> list[dict]:
    """Explain a Vigenère encryption or decryption step by step.

    The "Letter table" step holds one row per letter:
    ``{"plain", "key", "shift", "cipher"}`` (the same columns in both modes).

    Raises:
        ValueError: for an invalid mode or key.
    """
    mode = check_mode(mode)
    k = _clean_key(key)
    direction = +1 if mode == "encrypt" else -1
    output = _transform(text, k, direction)

    rows = []
    key_stream = []
    j = 0
    for ch, out in zip(text, output):
        if not is_letter(ch):
            key_stream.append(" ")
            continue
        key_letter = k[j % len(k)]
        key_stream.append(key_letter)
        plain, cipher = (ch, out) if mode == "encrypt" else (out, ch)
        rows.append({"plain": plain, "key": key_letter, "shift": ALPHABET.index(key_letter), "cipher": cipher})
        j += 1

    formula = "C = (P + K) mod 26" if mode == "encrypt" else "P = (C − K) mod 26"
    return [
        step(
            "Formula",
            f"Each key letter is a Caesar shift (A = 0 ... Z = 25). {formula}, "
            "using the next key letter for every letter of the text.",
            {"key": k, "shifts": [ALPHABET.index(c) for c in k], "formula": formula},
        ),
        step(
            "Key stream",
            f"The key {k} is repeated under the letters of the text. Spaces and "
            "punctuation are skipped and do not use up key letters.",
            {"text": text, "key_stream": "".join(key_stream)},
        ),
        step("Letter table", f"{len(rows)} letters, each shifted by its key letter.", rows),
        step("Result", f"The {mode}ed text.", {"output": output}),
        step("Security", SECURITY_NOTE),
    ]


def estimate_key_length(text: str, max_length: int = 16) -> dict:
    """Estimate the key length of a Vigenère ciphertext with the index of coincidence.

    For each candidate length L, split the letters into L columns (every L-th
    letter). If L is the real key length, every column was encrypted with one
    Caesar shift, so its index of coincidence looks like English (≈ 0.067);
    otherwise it looks random (≈ 0.038). Multiples of the real length score
    just as well, so the shortest length that scores close to the best is
    chosen. Works best with a few hundred letters.

    Returns:
        ``{"length": best_guess, "scores": [{"length", "ic"}, ...]}``

    Raises:
        ValueError: if the text has fewer than 20 letters.
    """
    letters = letters_only(text)
    if len(letters) < MIN_LETTERS_FOR_ESTIMATE:
        raise ValueError(
            f"Need at least {MIN_LETTERS_FOR_ESTIMATE} letters to estimate the key length."
        )

    # Every column needs at least 2 letters for its index of coincidence.
    max_length = max(1, min(max_length, len(letters) // 2))
    scores = []
    for length in range(1, max_length + 1):
        columns = [letters[i::length] for i in range(length)]
        average = sum(index_of_coincidence(column) for column in columns) / length
        scores.append({"length": length, "ic": round(average, 4)})

    best_ic = max(s["ic"] for s in scores)
    guess = next(s["length"] for s in scores if s["ic"] >= 0.9 * best_ic)
    return {"length": guess, "scores": scores}
