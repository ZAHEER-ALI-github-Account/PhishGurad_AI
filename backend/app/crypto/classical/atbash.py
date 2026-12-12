"""
Atbash cipher (Lab 04 extension — fixed substitution).

An ancient Hebrew cipher: the alphabet is simply mirrored.

    A B C D E F G H I J K L M
    Z Y X W V U T S R Q P O N

With A = 0 ... Z = 25 the rule is  E(x) = 25 − x.  Applying it twice gives
25 − (25 − x) = x, so encryption and decryption are the same operation.
(It is the Affine cipher with a = 25, b = 25.)

Example:  HELLO → SVOOL

Why it is not secure: there is no key at all — there is only one Atbash
mapping, so anyone who knows the method can read the message.
"""

from app.crypto.utils import ALPHABET, EDUCATIONAL_LABEL, check_mode, is_letter, map_letters, step

SECURITY_NOTE = (
    "No key at all — one fixed mapping that anyone can reverse. "
    f"{EDUCATIONAL_LABEL}."
)

#: The mirrored alphabet: the letter at position x is 25 − x.
REVERSED_ALPHABET = ALPHABET[::-1]


def encrypt(text: str) -> str:
    """Encrypt by mirroring the alphabet: E(x) = 25 − x (``"HELLO"`` → ``"SVOOL"``).

    Case is preserved; spaces, digits and punctuation are unchanged.
    """
    return map_letters(text, lambda x: 25 - x)


def decrypt(text: str) -> str:
    """Decrypt — identical to encrypt, because mirroring twice restores the text."""
    return map_letters(text, lambda x: 25 - x)


def explain(text: str, mode: str) -> list[dict]:
    """Explain the Atbash cipher step by step.

    The "Letter-by-letter mapping" step lists ``{"from", "x", "calculation", "to"}``
    for every letter.

    Raises:
        ValueError: if ``mode`` is not "encrypt" or "decrypt".
    """
    mode = check_mode(mode)
    output = encrypt(text)

    mapping = []
    for ch, out in zip(text, output):
        if is_letter(ch):
            x = ALPHABET.index(ch.upper())
            mapping.append({"from": ch, "x": x, "calculation": f"25 − {x} = {25 - x}", "to": out})

    same = "Decryption is the same operation as encryption." if mode == "decrypt" else (
        "Running it again gives the original text back."
    )
    return [
        step(
            "Mirrored alphabet",
            "The alphabet is written backwards under itself: A ↔ Z, B ↔ Y, C ↔ X, ...",
            {"plain": ALPHABET, "mirrored": REVERSED_ALPHABET},
        ),
        step(
            "Formula",
            "With A = 0 ... Z = 25, each letter x becomes 25 − x.",
            {"formula": "E(x) = 25 − x"},
        ),
        step(
            "Letter-by-letter mapping",
            f"{len(mapping)} letters changed. Case is kept; spaces, digits and "
            "punctuation are left as they are.",
            mapping,
        ),
        step("Result", f"The {mode}ed text. {same}", {"output": output}),
        step("Security", SECURITY_NOTE),
    ]
