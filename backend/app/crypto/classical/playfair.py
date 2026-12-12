"""
Playfair cipher (Lab 06).

Invented by Charles Wheatstone (1854) and named after Lord Playfair, who
promoted it. It encrypts PAIRS of letters (digraphs) with a 5×5 key square,
so the same letter does not always become the same cipher letter.

1. Key square — write the key's letters (uppercase, J → I, duplicates
   dropped), then the rest of the alphabet without J: 25 letters → 5×5.
2. Prepare the message — letters only, uppercase, J → I, split into pairs.
   A pair of two equal letters gets an X between them (BALLOON → BA LX LO ON);
   an odd last letter is padded with X. (Q is used instead when the letter
   itself is X, so a pair never holds two equal letters.)
3. Encrypt each pair by where its two letters sit in the square:
   * same row    → take the letter to the RIGHT of each (wrapping around)
   * same column → take the letter BELOW each (wrapping around)
   * rectangle   → each letter keeps its own row and takes the column
                   of the other letter
   Decryption uses LEFT / ABOVE instead; the rectangle rule undoes itself.

Example: key MONARCHY, message INSTRUMENTS → IN ST RU ME NT SX → GATLMZCLRQXA
"""

from app.crypto.utils import EDUCATIONAL_LABEL, check_mode, letters_only, step

SECURITY_NOTE = (
    "Hides single-letter frequencies, but letter pairs still leak patterns — "
    f"digraph frequency analysis breaks it. {EDUCATIONAL_LABEL}."
)

#: The 25-letter Playfair alphabet: J is merged into I so the letters fit 5×5.
PLAYFAIR_ALPHABET = "ABCDEFGHIKLMNOPQRSTUVWXYZ"
SIZE = 5
FILLER = "X"
ALT_FILLER = "Q"

_RULE_TEXT = {
    ("row", "encrypt"): "Same row → take the letter to the right of each (wrapping around).",
    ("row", "decrypt"): "Same row → take the letter to the left of each (wrapping around).",
    ("column", "encrypt"): "Same column → take the letter below each (wrapping around).",
    ("column", "decrypt"): "Same column → take the letter above each (wrapping around).",
    ("rectangle", "encrypt"): "Rectangle → each letter keeps its row and takes the other letter's column.",
    ("rectangle", "decrypt"): "Rectangle → each letter keeps its row and takes the other letter's column.",
}


def _normalize(text: str) -> str:
    """Letters only, uppercase, with J replaced by I."""
    return letters_only(text).replace("J", "I")


def _filler_for(letter: str) -> str:
    """The filler used after ``letter``: X normally, Q when the letter is X itself."""
    return ALT_FILLER if letter == FILLER else FILLER


def key_square(key: str) -> list[list[str]]:
    """Build the 5×5 Playfair key square from ``key``.

    The key is uppercased, J becomes I, non-letters and repeated letters are
    dropped, and the remaining letters of the alphabet (without J) fill the
    rest of the square in order.

    >>> key_square("MONARCHY")[0]
    ['M', 'O', 'N', 'A', 'R']

    Raises:
        ValueError: if the key contains no letters.
    """
    key_letters = _normalize(key)
    if not key_letters:
        raise ValueError("Playfair key must contain at least one letter (A–Z).")
    # dict.fromkeys keeps only the first time each letter appears, in order.
    ordered = "".join(dict.fromkeys(key_letters + PLAYFAIR_ALPHABET))
    return [list(ordered[row * SIZE:(row + 1) * SIZE]) for row in range(SIZE)]


def _positions(square: list[list[str]]) -> dict[str, tuple[int, int]]:
    """Map every letter of the square to its (row, column), both 0-based."""
    return {
        letter: (row, col)
        for row, letters in enumerate(square)
        for col, letter in enumerate(letters)
    }


def prepare(text: str) -> list[str]:
    """Split a plaintext message into Playfair digraphs.

    Letters only, uppercase, J → I. When the two letters of a pair would be
    equal, an X is inserted between them and the second letter starts the next
    pair. An odd final letter is padded with X. Q is used instead of X when the
    letter is X itself, so no pair ever holds two equal letters.

    >>> prepare("BALLOON")
    ['BA', 'LX', 'LO', 'ON']
    """
    letters = _normalize(text)
    pairs = []
    i = 0
    while i < len(letters):
        first = letters[i]
        second = letters[i + 1] if i + 1 < len(letters) else None
        if second is None or second == first:
            # Odd last letter, or a double letter such as "LL": add a filler and
            # use up only one letter, so the second L starts the next pair.
            pairs.append(first + _filler_for(first))
            i += 1
        else:
            pairs.append(first + second)
            i += 2
    return pairs


def _cipher_pairs(text: str) -> list[str]:
    """Split a ciphertext into pairs, checking it can be Playfair ciphertext."""
    letters = _normalize(text)
    if not letters:
        raise ValueError("Text must contain at least one letter (A–Z) to decrypt.")
    if len(letters) % 2:
        raise ValueError(
            "Playfair ciphertext must have an even number of letters — it is always made of pairs."
        )
    return [letters[i:i + 2] for i in range(0, len(letters), 2)]


def _transform_pair(
    pair: str,
    square: list[list[str]],
    positions: dict[str, tuple[int, int]],
    direction: int,
) -> tuple[str, str]:
    """Encrypt (direction +1) or decrypt (direction −1) one pair.

    Returns ``(result, rule)`` where rule is "row", "column" or "rectangle".
    Moving right/down is +1 and left/up is −1; "mod 5" wraps around the square.
    """
    (row_a, col_a), (row_b, col_b) = positions[pair[0]], positions[pair[1]]
    if row_a == row_b:
        rule = "row"
        result = square[row_a][(col_a + direction) % SIZE] + square[row_b][(col_b + direction) % SIZE]
    elif col_a == col_b:
        rule = "column"
        result = square[(row_a + direction) % SIZE][col_a] + square[(row_b + direction) % SIZE][col_b]
    else:
        # The two letters are opposite corners of a rectangle; swap their columns.
        rule = "rectangle"
        result = square[row_a][col_b] + square[row_b][col_a]
    return result, rule


def encrypt(text: str, key: str) -> str:
    """Encrypt ``text`` with the Playfair cipher under ``key``.

    The output is uppercase letters with no spaces.

    >>> encrypt("INSTRUMENTS", key="MONARCHY")
    'GATLMZCLRQXA'

    Raises:
        ValueError: if the key or the text contains no letters.
    """
    square = key_square(key)
    pairs = prepare(text)
    if not pairs:
        raise ValueError("Text must contain at least one letter (A–Z) to encrypt.")
    positions = _positions(square)
    return "".join(_transform_pair(pair, square, positions, +1)[0] for pair in pairs)


def decrypt(text: str, key: str) -> str:
    """Decrypt Playfair ciphertext ``text`` under ``key``.

    Returns the RAW plaintext, still containing the filler/padding letters
    (``"GATLMZCLRQXA"`` → ``"INSTRUMENTSX"``). Use :func:`clean_decrypted` for a
    best guess at the original message.

    Raises:
        ValueError: if the key has no letters, or the text is not an even
            number of letters.
    """
    square = key_square(key)
    pairs = _cipher_pairs(text)
    positions = _positions(square)
    return "".join(_transform_pair(pair, square, positions, -1)[0] for pair in pairs)


def clean_decrypted(text: str) -> str:
    """Best guess at the original message: remove the Playfair filler letters.

    Removes:
    * a filler sitting second in a pair between two equal letters
      ("BALXLOON" → "BALLOON");
    * the padding letter at the very end ("INSTRUMENTSX" → "INSTRUMENTS").

    This is only a best guess: a genuine X in the same position would also be
    removed, and a J turned into I during encryption cannot be restored.
    """
    letters = letters_only(text)
    n = len(letters)

    # Trailing padding: the last letter of an even-length text that matches the filler rule.
    end = n
    if n >= 2 and n % 2 == 0 and letters[-1] == _filler_for(letters[-2]):
        end = n - 1

    kept = []
    for i in range(end):
        ch = letters[i]
        is_filler = (
            i % 2 == 1                          # fillers are always 2nd in a pair
            and i + 1 < n
            and letters[i - 1] == letters[i + 1]
            and ch == _filler_for(letters[i - 1])
        )
        if not is_filler:
            kept.append(ch)
    return "".join(kept)


def explain(text: str, mode: str, key: str) -> list[dict]:
    """Explain a Playfair encryption or decryption step by step.

    Steps: the key square, the digraphs, then one step per digraph whose data
    is ``{"pair", "positions", "rule", "result"}``. ``positions`` holds one
    ``{"letter", "row", "col"}`` per letter with 0-based indices (for
    highlighting the square); the detail text uses 1-based row/column numbers.

    Raises:
        ValueError: for an invalid mode, key or text.
    """
    mode = check_mode(mode)
    square = key_square(key)
    positions = _positions(square)
    key_letters = "".join(dict.fromkeys(_normalize(key)))

    steps = [
        step(
            "Key square",
            f"The key letters {key_letters} (uppercase, J → I, repeats removed) fill "
            "the square first, then the rest of the alphabet without J.",
            square,
        )
    ]

    if mode == "encrypt":
        pairs = prepare(text)
        if not pairs:
            raise ValueError("Text must contain at least one letter (A–Z) to encrypt.")
        steps.append(step(
            "Prepare the message",
            "Letters only, uppercase, J → I, split into pairs. Equal letters in a pair "
            "get an X between them (Q if the letter is X); an odd last letter is padded "
            "the same way.",
            pairs,
        ))
        direction = +1
    else:
        pairs = _cipher_pairs(text)
        steps.append(step("Split into pairs", "The ciphertext is read two letters at a time.", pairs))
        direction = -1

    results = []
    for number, pair in enumerate(pairs, start=1):
        result, rule = _transform_pair(pair, square, positions, direction)
        results.append(result)
        pair_positions = [
            {"letter": letter, "row": positions[letter][0], "col": positions[letter][1]}
            for letter in pair
        ]
        where = "; ".join(
            f"{p['letter']} is at row {p['row'] + 1}, column {p['col'] + 1}" for p in pair_positions
        )
        steps.append(step(
            f"Pair {number}: {pair} → {result}",
            f"{where}. {_RULE_TEXT[(rule, mode)]}",
            {"pair": pair, "positions": pair_positions, "rule": rule, "result": result},
        ))

    output = "".join(results)
    if mode == "encrypt":
        steps.append(step("Result", "Join the encrypted pairs.", {"output": output}))
    else:
        steps.append(step(
            "Result",
            "The raw decrypted text still contains the filler letters. The cleaned "
            "version removes them — a best guess, because a genuine X in the same "
            "place would also be removed, and J was turned into I.",
            {"output": output, "cleaned": clean_decrypted(output)},
        ))
    steps.append(step("Security", SECURITY_NOTE))
    return steps
