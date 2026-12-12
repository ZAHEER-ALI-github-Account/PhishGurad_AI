"""
Shared helpers for the PhishGuard AI crypto engine.

Pure Python on purpose (rule R2): no FastAPI, no database, no third-party
imports. The classical ciphers are built from these small building blocks.

Letters are treated as numbers so the ciphers can be written as maths:

    A = 0, B = 1, C = 2, ..., Z = 25

and all arithmetic is done "mod 26", so counting past Z wraps back to A.
"""

from collections.abc import Callable
from typing import Any

#: The 26-letter English alphabet. A letter's index here is its number x
#: in the cipher formulas (A = 0 ... Z = 25).
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

#: Number of letters, i.e. the modulus m in "mod 26" arithmetic.
ALPHABET_SIZE = len(ALPHABET)

#: Label shown on every insecure / teaching-only tool (rule R8).
EDUCATIONAL_LABEL = "Educational — not secure"

#: The two modes accepted by every cipher's explain() function.
MODES = ("encrypt", "decrypt")


def is_letter(ch: str) -> bool:
    """Return True if ``ch`` is a single ASCII letter (A–Z or a–z).

    ``str.isalpha()`` is not used because it also accepts letters such as
    "é" or Urdu characters, which are not part of the 26-letter alphabet.
    """
    return len(ch) == 1 and ("A" <= ch <= "Z" or "a" <= ch <= "z")


def shift_letter(ch: str, k: int) -> str:
    """Shift one letter ``k`` places along the alphabet, wrapping around.

    The maths: turn the letter into a number x (A = 0 ... Z = 25), compute
    (x + k) mod 26, then turn the number back into a letter. A negative ``k``
    shifts backwards, which is how decryption works. Python's ``%`` always
    returns a value from 0 to 25 here, even when x + k is negative.

    Case is preserved ("a" stays lowercase) and anything that is not an ASCII
    letter (spaces, digits, punctuation, "é") is returned unchanged.

    >>> shift_letter("X", 3)
    'A'
    >>> shift_letter("b", -1)
    'a'
    >>> shift_letter("!", 5)
    '!'
    """
    if "A" <= ch <= "Z":
        base = ord("A")
    elif "a" <= ch <= "z":
        base = ord("a")
    else:
        return ch
    x = ord(ch) - base
    return chr((x + k) % ALPHABET_SIZE + base)


def map_letters(text: str, func: Callable[[int], int]) -> str:
    """Replace every ASCII letter using a formula on its number.

    Each letter is turned into x (A = 0 ... Z = 25), replaced by the letter
    for ``func(x) mod 26``, and keeps its case. Anything that is not an ASCII
    letter is left unchanged. This is how every "one letter → one letter"
    cipher works (Caesar, Affine, Atbash); only the formula differs.

    >>> map_letters("Hello!", lambda x: 25 - x)   # Atbash
    'Svool!'
    """
    result = []
    for ch in text:
        if "A" <= ch <= "Z":
            base = ord("A")
        elif "a" <= ch <= "z":
            base = ord("a")
        else:
            result.append(ch)
            continue
        result.append(chr(func(ord(ch) - base) % ALPHABET_SIZE + base))
    return "".join(result)


def letters_only(text: str) -> str:
    """Keep only the ASCII letters of ``text``, converted to uppercase.

    >>> letters_only("Hello, World! 123")
    'HELLOWORLD'
    """
    return "".join(ch for ch in text if is_letter(ch)).upper()


def gcd(a: int, b: int) -> int:
    """Greatest common divisor using Euclid's algorithm.

    Repeatedly replace (a, b) with (b, a mod b). When b reaches 0, a is the
    gcd. Example: gcd(48, 18): (48, 18) → (18, 12) → (12, 6) → (6, 0) → 6.

    >>> gcd(48, 18)
    6
    """
    a, b = abs(a), abs(b)
    while b:
        a, b = b, a % b
    return a


def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """Extended Euclid: return ``(g, x, y)`` with ``a·x + b·y = g = gcd(a, b)``.

    It runs Euclid's algorithm while also tracking how each remainder can be
    written as a combination of the original a and b. When the remainder
    reaches 0, the previous remainder is the gcd and its coefficients are x, y.

    >>> extended_gcd(5, 26)   # 5·(−5) + 26·1 = 1
    (1, -5, 1)
    """
    old_r, r = a, b   # remainders
    old_x, x = 1, 0   # coefficients of a
    old_y, y = 0, 1   # coefficients of b
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_x, x = x, old_x - q * x
        old_y, y = y, old_y - q * y
    return old_r, old_x, old_y


def mod_inverse(a: int, m: int) -> int:
    """Return the modular inverse of ``a`` modulo ``m``.

    The inverse a⁻¹ is the number with (a · a⁻¹) mod m = 1. Extended Euclid
    gives a·x + m·y = gcd(a, m); when that gcd is 1, taking both sides mod m
    leaves a·x ≡ 1 (mod m), so x mod m is the inverse. If gcd(a, m) ≠ 1 there
    is no inverse.

    Raises:
        ValueError: if ``m`` is less than 2 or ``a`` has no inverse modulo ``m``.

    >>> mod_inverse(5, 26)    # 5 · 21 = 105 = 4·26 + 1
    21
    """
    if m < 2:
        raise ValueError("Modulus must be at least 2.")
    g, x, _ = extended_gcd(a % m, m)
    if g != 1:
        raise ValueError(
            f"{a} has no inverse modulo {m} because gcd({a}, {m}) = {g}, not 1."
        )
    return x % m


def check_mode(mode: str) -> str:
    """Validate an ``explain()`` mode and return it in lowercase.

    Raises:
        ValueError: if the mode is not "encrypt" or "decrypt".
    """
    normalized = str(mode).strip().lower()
    if normalized not in MODES:
        raise ValueError("Mode must be 'encrypt' or 'decrypt'.")
    return normalized


def step(title: str, detail: str, data: Any = None) -> dict:
    """Build one explanation step in the common shape ``{"title", "detail", "data"}``."""
    return {"title": title, "detail": detail, "data": data}
