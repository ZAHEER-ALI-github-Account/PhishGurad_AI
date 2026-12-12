"""
Reverse cipher (Lab 04 — Cryptography Basics).

The simplest possible "cipher": write the message backwards.

    HELLO  →  OLLEH

With n characters, the character at position i moves to position n − 1 − i
(positions start at 0). Reversing twice gives the original text back, so
encryption and decryption are the same operation.

Why it is not secure: there is no key. Kerckhoffs's principle says a cipher
must stay secure even when the attacker knows the algorithm — only the key
may be secret. Here, knowing the algorithm is enough to read every message.
"""

from app.crypto.utils import EDUCATIONAL_LABEL, check_mode, step

SECURITY_NOTE = (
    "No key at all — anyone who knows the method can read the message "
    f"(Kerckhoffs's principle). {EDUCATIONAL_LABEL}."
)


def encrypt(text: str) -> str:
    """Encrypt by reversing the text: ``"HELLO"`` → ``"OLLEH"``.

    Every character (letters, spaces, digits, punctuation) is kept; only the
    order changes.
    """
    # A slice with step −1 walks the string from the last character to the first.
    return text[::-1]


def decrypt(text: str) -> str:
    """Decrypt by reversing again — reversing twice restores the original."""
    return text[::-1]


def explain(text: str, mode: str) -> list[dict]:
    """Explain the reverse cipher step by step.

    Returns steps in the common ``{"title", "detail", "data"}`` shape. The
    "Index mapping" step lists where every character moves:
    ``{"char", "from", "to"}`` with 0-based positions.

    Raises:
        ValueError: if ``mode`` is not "encrypt" or "decrypt".
    """
    mode = check_mode(mode)
    n = len(text)
    output = encrypt(text) if mode == "encrypt" else decrypt(text)
    mapping = [{"char": ch, "from": i, "to": n - 1 - i} for i, ch in enumerate(text)]

    result_detail = "Read the characters from last to first."
    if mode == "decrypt":
        result_detail += " Decryption is the same operation as encryption."

    return [
        step("Input", f"{n} characters to {mode}.", {"text": text, "length": n}),
        step(
            "Index mapping",
            f"The character at position i moves to position n − 1 − i "
            f"(n = {n}, positions start at 0).",
            mapping,
        ),
        step("Result", result_detail, {"output": output}),
        step("Security", SECURITY_NOTE),
    ]
