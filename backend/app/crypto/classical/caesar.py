"""
Caesar cipher (Lab 05).

Each letter is replaced by the letter k places further along the alphabet,
wrapping from Z back to A. With letters numbered A = 0 ... Z = 25:

    Encrypt:  E(x) = (x + k) mod 26
    Decrypt:  D(x) = (x − k) mod 26

Example with k = 3:  HELLO → KHOOR

Case is preserved and anything that is not a letter (spaces, digits,
punctuation) passes through unchanged.

Why it is not secure — two attacks are included:
* Brute force: there are only 25 useful keys, so simply try them all.
* Frequency analysis: score every candidate with chi-squared against normal
  English letter frequencies; the most English-looking one is almost always
  the plaintext, so the cipher can be cracked automatically.
"""

from app.crypto.analysis.frequency import chi_squared
from app.crypto.utils import (
    ALPHABET,
    ALPHABET_SIZE,
    EDUCATIONAL_LABEL,
    check_mode,
    is_letter,
    letters_only,
    shift_letter,
    step,
)

SECURITY_NOTE = f"Only 25 keys — broken by brute force. {EDUCATIONAL_LABEL}."

MIN_SHIFT = 1
MAX_SHIFT = 25


def _validate_shift(shift: int) -> int:
    """Return ``shift`` if it is a whole number from 1 to 25, else raise ValueError."""
    # bool is a subclass of int in Python (True == 1), so reject it explicitly.
    if isinstance(shift, bool) or not isinstance(shift, int):
        raise ValueError("Shift must be a whole number from 1 to 25.")
    if not MIN_SHIFT <= shift <= MAX_SHIFT:
        raise ValueError(
            f"Shift must be from 1 to 25 (got {shift}). Shifts of 0 or 26 change "
            "nothing, and bigger shifts just repeat these 25."
        )
    return shift


def encrypt(text: str, shift: int) -> str:
    """Encrypt ``text`` with E(x) = (x + k) mod 26, where k = ``shift``.

    >>> encrypt("Hello, World!", shift=3)
    'Khoor, Zruog!'

    Raises:
        ValueError: if ``shift`` is not a whole number from 1 to 25.
    """
    k = _validate_shift(shift)
    return "".join(shift_letter(ch, k) for ch in text)


def decrypt(text: str, shift: int) -> str:
    """Decrypt ``text`` with D(x) = (x − k) mod 26, where k = ``shift``.

    >>> decrypt("KHOOR", shift=3)
    'HELLO'

    Raises:
        ValueError: if ``shift`` is not a whole number from 1 to 25.
    """
    k = _validate_shift(shift)
    return "".join(shift_letter(ch, -k) for ch in text)


def explain(text: str, mode: str, shift: int) -> list[dict]:
    """Explain a Caesar encryption or decryption step by step.

    Steps: the formula, the plain alphabet next to the shifted alphabet, a
    per-letter mapping ``{"from", "x", "calculation", "to"}``, and the result.

    Raises:
        ValueError: for an invalid mode or shift.
    """
    mode = check_mode(mode)
    k = _validate_shift(shift)

    # Rotating the alphabet left by k puts letter (x + k) under letter x.
    shifted_alphabet = ALPHABET[k:] + ALPHABET[:k]

    if mode == "encrypt":
        signed_shift, operator = k, "+"
        formula = f"E(x) = (x + {k}) mod 26"
        alphabet_detail = (
            "Find each plain letter in the top row; the letter below it is its "
            f"cipher letter. The bottom row is the alphabet moved {k} places."
        )
    else:
        signed_shift, operator = -k, "−"
        formula = f"D(x) = (x − {k}) mod 26"
        alphabet_detail = (
            "Find each cipher letter in the bottom row; the letter above it is "
            "the plain letter."
        )

    mapping = []
    for ch in text:
        if not is_letter(ch):
            continue
        x = ALPHABET.index(ch.upper())
        y = (x + signed_shift) % ALPHABET_SIZE
        mapping.append({
            "from": ch,
            "x": x,
            "calculation": f"({x} {operator} {k}) mod 26 = {y}",
            "to": shift_letter(ch, signed_shift),
        })

    output = encrypt(text, k) if mode == "encrypt" else decrypt(text, k)

    return [
        step(
            "Formula",
            f"Number the letters A = 0 ... Z = 25, then apply {formula} to each letter.",
            {"shift": k, "formula": formula},
        ),
        step(
            "Plain vs shifted alphabet",
            alphabet_detail,
            {"plain": ALPHABET, "shifted": shifted_alphabet},
        ),
        step(
            "Letter-by-letter mapping",
            f"{len(mapping)} letters changed. Case is kept; spaces, digits and "
            "punctuation are left as they are.",
            mapping,
        ),
        step("Result", f"The {mode}ed text.", {"output": output}),
        step("Security", SECURITY_NOTE),
    ]


def brute_force(text: str) -> list[dict]:
    """Try all 25 shifts on a ciphertext and rank them, most English-like first.

    Each entry is ``{"shift", "text", "score"}``: ``shift`` is the key that
    decrypts ``text`` into that candidate, and ``score`` is its chi-squared
    value (lower = more like English).

    Raises:
        ValueError: if the text has no letters, so there is nothing to score.
    """
    if not letters_only(text):
        raise ValueError("Text must contain at least one letter (A–Z) to attack.")

    candidates = []
    for k in range(MIN_SHIFT, MAX_SHIFT + 1):
        candidate = decrypt(text, k)
        candidates.append({"shift": k, "text": candidate, "score": chi_squared(candidate)})

    candidates.sort(key=lambda c: c["score"])
    for candidate in candidates:
        candidate["score"] = round(candidate["score"], 2)
    return candidates


def crack(text: str) -> dict:
    """Break a Caesar ciphertext automatically with frequency analysis.

    Returns ``{"shift", "plaintext", "confidence"}``. Confidence (0–1) is a
    simple heuristic: how far the best candidate's chi-squared score is ahead
    of the runner-up, ``(second − best) / second``. Close to 1 means a clear
    winner; close to 0 means two candidates look equally English, which
    happens with very short texts.

    Raises:
        ValueError: if the text has no letters.
    """
    ranked = brute_force(text)
    best, runner_up = ranked[0], ranked[1]
    if runner_up["score"] > 0:
        confidence = (runner_up["score"] - best["score"]) / runner_up["score"]
    else:
        confidence = 0.0
    return {
        "shift": best["shift"],
        "plaintext": best["text"],
        "confidence": round(confidence, 2),
    }
