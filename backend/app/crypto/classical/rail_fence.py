"""
Rail Fence cipher (Lab 04 extension — transposition).

The message is written in a zig-zag down and up across a number of "rails",
then read off one rail at a time. Letters are only rearranged, never changed.

    3 rails, WEAREDISCOVEREDFLEEATONCE:

    W . . . E . . . C . . . R . . . L . . . T . . . E
    . E . R . D . S . O . E . E . F . E . A . O . C .
    . . A . . . I . . . V . . . D . . . E . . . N . .

    → WECRLTE + ERDSOEEFEAOC + AIVDEN = WECRLTEERDSOEEFEAOCAIVDEN

Every character (spaces and punctuation too) takes part, so decryption gives
back the exact original text.

Decryption first rebuilds the zig-zag to learn how many characters sit on
each rail, cuts the ciphertext into rails of those lengths, then reads the
characters back in zig-zag order.

Why it is not secure: there are only a handful of possible rail counts, so
an attacker simply tries them all.
"""

from app.crypto.utils import EDUCATIONAL_LABEL, check_mode, step

SECURITY_NOTE = (
    "Only rearranges the letters, and there are very few rail counts to try — "
    f"brute force is instant. {EDUCATIONAL_LABEL}."
)

MIN_RAILS = 2
MAX_RAILS = 10


def _validate_rails(rails: int) -> int:
    """Return ``rails`` if it is a whole number from 2 to 10, else raise ValueError."""
    # bool is a subclass of int in Python (True == 1), so reject it explicitly.
    if isinstance(rails, bool) or not isinstance(rails, int):
        raise ValueError("Rails must be a whole number from 2 to 10.")
    if not MIN_RAILS <= rails <= MAX_RAILS:
        raise ValueError(
            f"Rails must be from 2 to 10 (got {rails}). One rail would leave the text unchanged."
        )
    return rails


def _rail_pattern(length: int, rails: int) -> list[int]:
    """Rail number (0 = top) of each position in the zig-zag.

    The pattern repeats every 2·(rails − 1) positions: for 3 rails it is
    0 1 2 1 | 0 1 2 1 | ... — down to the bottom rail, then back up.
    """
    cycle = 2 * (rails - 1)
    pattern = []
    for i in range(length):
        position = i % cycle
        pattern.append(position if position < rails else cycle - position)
    return pattern


def encrypt(text: str, rails: int) -> str:
    """Encrypt by writing ``text`` in a zig-zag over ``rails`` rails and reading rail by rail.

    >>> encrypt("WEAREDISCOVEREDFLEEATONCE", rails=3)
    'WECRLTEERDSOEEFEAOCAIVDEN'

    Raises:
        ValueError: if ``rails`` is not a whole number from 2 to 10.
    """
    k = _validate_rails(rails)
    pattern = _rail_pattern(len(text), k)
    return "".join(ch for rail in range(k) for ch, r in zip(text, pattern) if r == rail)


def _rail_lengths(length: int, rails: int) -> list[int]:
    """How many characters land on each rail for a text of this length."""
    pattern = _rail_pattern(length, rails)
    return [pattern.count(rail) for rail in range(rails)]


def decrypt(text: str, rails: int) -> str:
    """Decrypt a Rail Fence ciphertext.

    1. Rebuild the zig-zag for this length to find how many characters each rail holds.
    2. Cut the ciphertext into rails of those lengths (top rail first).
    3. Walk the zig-zag again, taking the next unused character from each rail.

    >>> decrypt("WECRLTEERDSOEEFEAOCAIVDEN", rails=3)
    'WEAREDISCOVEREDFLEEATONCE'

    Raises:
        ValueError: if ``rails`` is not a whole number from 2 to 10.
    """
    k = _validate_rails(rails)
    pattern = _rail_pattern(len(text), k)

    rail_texts = []
    start = 0
    for length in _rail_lengths(len(text), k):
        rail_texts.append(text[start:start + length])
        start += length

    next_index = [0] * k
    result = []
    for rail in pattern:
        result.append(rail_texts[rail][next_index[rail]])
        next_index[rail] += 1
    return "".join(result)


def explain(text: str, mode: str, rails: int) -> list[dict]:
    """Explain a Rail Fence encryption or decryption step by step.

    The "Zig-zag grid" step's data is a list of rows (one per rail); each
    row has one cell per character position, holding the character on that
    rail or None for an empty cell.

    Raises:
        ValueError: for an invalid mode or rail count.
    """
    mode = check_mode(mode)
    k = _validate_rails(rails)
    n = len(text)
    pattern = _rail_pattern(n, k)

    if mode == "encrypt":
        plaintext, output = text, encrypt(text, k)
    else:
        plaintext = output = decrypt(text, k)

    grid = [[ch if r == rail else None for ch, r in zip(plaintext, pattern)] for rail in range(k)]
    rail_texts = ["".join(ch for ch, r in zip(plaintext, pattern) if r == rail) for rail in range(k)]

    steps = [
        step(
            "Zig-zag pattern",
            f"Characters go down rails 1 → {k} and back up again; the pattern repeats "
            f"every {2 * (k - 1)} characters.",
            {"rails": k, "pattern": pattern},
        ),
    ]
    if mode == "encrypt":
        steps += [
            step("Zig-zag grid", "Write the text along the zig-zag.", grid),
            step(
                "Read rail by rail",
                "Read each rail from left to right, top rail first, and join them.",
                [{"rail": i + 1, "text": t} for i, t in enumerate(rail_texts)],
            ),
        ]
    else:
        steps += [
            step(
                "Rail lengths",
                "Counting the zig-zag positions shows how many characters each rail holds.",
                [{"rail": i + 1, "length": len(t)} for i, t in enumerate(rail_texts)],
            ),
            step(
                "Cut the ciphertext into rails",
                "Split the ciphertext into pieces of those lengths, top rail first.",
                [{"rail": i + 1, "text": t} for i, t in enumerate(rail_texts)],
            ),
            step("Zig-zag grid", "Put each rail's characters back on its rail.", grid),
            step("Read along the zig-zag", "Follow the zig-zag from left to right to read the message.", None),
        ]
    steps += [
        step("Result", f"The {mode}ed text.", {"output": output}),
        step("Security", SECURITY_NOTE),
    ]
    return steps
