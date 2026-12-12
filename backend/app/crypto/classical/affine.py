"""
Affine cipher (Lab 04 extension — monoalphabetic substitution).

Each letter x (A = 0 ... Z = 25) is multiplied by a and shifted by b:

    Encrypt:  E(x) = (a·x + b) mod 26
    Decrypt:  D(y) = a⁻¹·(y − b) mod 26

a⁻¹ is the modular inverse of a: the number with (a · a⁻¹) mod 26 = 1.
It exists only when a and 26 share no factor (gcd(a, 26) = 1), so a must
be one of 1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25. With an even a, or
a = 13, two plain letters would map to the same cipher letter and the
message could not be decrypted.

Example: a = 5, b = 8:  AFFINECIPHER → IHHWVCSWFRCP

Caesar is the special case a = 1; Atbash is a = 25, b = 25.

Why it is not secure: only 12 × 26 = 312 keys, so brute force is instant,
and knowing two plain/cipher letter pairs gives two equations that reveal
a and b.
"""

from app.crypto.utils import (
    ALPHABET,
    ALPHABET_SIZE,
    EDUCATIONAL_LABEL,
    check_mode,
    gcd,
    is_letter,
    map_letters,
    mod_inverse,
    step,
)

SECURITY_NOTE = (
    "Only 312 keys (12 × 26) — brute force breaks it, and two known letters reveal "
    f"the key. {EDUCATIONAL_LABEL}."
)

#: Every a from 1 to 25 that has an inverse modulo 26.
VALID_A = tuple(a for a in range(1, ALPHABET_SIZE) if gcd(a, ALPHABET_SIZE) == 1)


def _validate_key(a: int, b: int) -> tuple[int, int]:
    """Return ``(a, b)`` if they form a valid Affine key, else raise ValueError."""
    for name, value in (("a", a), ("b", b)):
        # bool is a subclass of int in Python (True == 1), so reject it explicitly.
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"Key {name} must be a whole number.")
    if a not in VALID_A:
        raise ValueError(
            f"a = {a} cannot be used: a must have no common factor with 26 "
            "(gcd(a, 26) = 1), otherwise the cipher cannot be decrypted. "
            f"Valid values: {', '.join(str(v) for v in VALID_A)}."
        )
    if not 0 <= b < ALPHABET_SIZE:
        raise ValueError(f"b must be from 0 to 25 (got {b}).")
    return a, b


def _inverse_table(a: int, m: int = ALPHABET_SIZE) -> list[dict]:
    """Rows of the extended Euclidean algorithm used to find a⁻¹ mod m.

    Each row keeps the rule r ≡ a·x (mod m). It starts with (r = m, x = 0)
    and (r = a, x = 1); every new row is "row before last − q × last row",
    where q is the whole-number quotient of the two remainders. When r
    reaches 1, the row says 1 ≡ a·x (mod m), so x mod m is the inverse.
    Only call this when gcd(a, m) = 1.
    """
    rows = [{"q": None, "r": m, "x": 0}, {"q": None, "r": a, "x": 1}]
    while rows[-1]["r"] > 1:
        before, last = rows[-2], rows[-1]
        q = before["r"] // last["r"]
        rows.append({"q": q, "r": before["r"] - q * last["r"], "x": before["x"] - q * last["x"]})
    return rows


def encrypt(text: str, a: int, b: int) -> str:
    """Encrypt ``text`` with E(x) = (a·x + b) mod 26. Case and non-letters are kept.

    >>> encrypt("AFFINECIPHER", a=5, b=8)
    'IHHWVCSWFRCP'

    Raises:
        ValueError: if a is not coprime with 26 or b is not from 0 to 25.
    """
    a, b = _validate_key(a, b)
    return map_letters(text, lambda x: a * x + b)


def decrypt(text: str, a: int, b: int) -> str:
    """Decrypt ``text`` with D(y) = a⁻¹·(y − b) mod 26.

    >>> decrypt("IHHWVCSWFRCP", a=5, b=8)
    'AFFINECIPHER'

    Raises:
        ValueError: if a is not coprime with 26 or b is not from 0 to 25.
    """
    a, b = _validate_key(a, b)
    a_inv = mod_inverse(a, ALPHABET_SIZE)
    return map_letters(text, lambda y: a_inv * (y - b))


def explain(text: str, mode: str, a: int, b: int) -> list[dict]:
    """Explain an Affine encryption or decryption step by step.

    Includes the key check, the modular-inverse working (extended Euclid
    table with rows ``{"q", "r", "x"}``) and a per-letter mapping
    ``{"from", "x", "calculation", "to"}``.

    Raises:
        ValueError: for an invalid mode or key.
    """
    mode = check_mode(mode)
    a, b = _validate_key(a, b)
    a_inv = mod_inverse(a, ALPHABET_SIZE)
    table = _inverse_table(a)
    last_x = table[-1]["x"]
    product = a * a_inv

    if mode == "encrypt":
        formula = f"E(x) = ({a}·x + {b}) mod 26"
        output = encrypt(text, a, b)
    else:
        formula = f"D(y) = {a_inv}·(y − {b}) mod 26"
        output = decrypt(text, a, b)

    mapping = []
    for ch, out in zip(text, output):
        if not is_letter(ch):
            continue
        x = ALPHABET.index(ch.upper())
        y = ALPHABET.index(out.upper())
        if mode == "encrypt":
            calculation = f"({a}·{x} + {b}) mod 26 = {y}"
        else:
            calculation = f"{a_inv}·({x} − {b}) mod 26 = {y}"
        mapping.append({"from": ch, "x": x, "calculation": calculation, "to": out})

    inverse_use = "It is what decryption multiplies by." if mode == "encrypt" else "Decryption multiplies by it."
    return [
        step(
            "Formula",
            f"Number the letters A = 0 ... Z = 25, then apply {formula} to each letter.",
            {"a": a, "b": b, "formula": formula},
        ),
        step(
            "Key check",
            f"gcd({a}, 26) = 1, so a = {a} has an inverse and the cipher can be undone. "
            f"Valid values of a: {', '.join(str(v) for v in VALID_A)}.",
            {"gcd": 1, "valid_a": list(VALID_A)},
        ),
        step(
            "Modular inverse",
            f"Extended Euclid keeps r ≡ {a}·x (mod 26) on every row; when r reaches 1, "
            f"x is the inverse: {a}⁻¹ = {last_x} mod 26 = {a_inv}. "
            f"Check: {a} × {a_inv} = {product} = {product // 26} × 26 + 1. {inverse_use}",
            {"a_inverse": a_inv, "table": table},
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
