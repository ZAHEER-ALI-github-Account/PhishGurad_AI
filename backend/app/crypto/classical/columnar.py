"""
Columnar transposition cipher (Lab 04 extension — transposition).

The message is written row by row into a grid with one column per key
letter, then the columns are read out in the alphabetical order of the key
letters (equal letters: left to right). Letters are only rearranged.

    key ZEBRAS → column order  Z E B R A S
                               6 3 2 4 1 5

    W E A R E D
    I S C O V E        read column 1 (A), then 2 (B), 3 (E), ...
    R E D F L E
    E A T O N C
    E X X X X X   ← the last row is padded with X

    → EVLNX ACDTX ESEAX ROFOX DEECX WIREE

Every character (spaces and punctuation too) is placed in the grid.
Decryption reverses the process: fill the columns in key order, then read
the rows. The X padding is still there afterwards; :func:`remove_padding`
removes it as a best guess.

Why it is not secure: letter frequencies are unchanged, and an attacker can
rearrange the columns (anagramming) until words appear.
"""

from app.crypto.utils import EDUCATIONAL_LABEL, check_mode, is_letter, step

SECURITY_NOTE = (
    "Only rearranges the letters — their frequencies stay the same, and rearranging "
    f"the columns until words appear recovers the text. {EDUCATIONAL_LABEL}."
)

PAD = "X"
MIN_KEY_LENGTH = 2


def _clean_key(key: str) -> str:
    """Return the key in uppercase, or raise ValueError if it is not a word of 2+ letters."""
    if not isinstance(key, str) or not key.strip():
        raise ValueError("Columnar key cannot be empty — enter a word such as ZEBRAS.")
    cleaned = key.strip()
    if not all(is_letter(ch) for ch in cleaned):
        raise ValueError("Columnar key must contain letters A–Z only (no spaces, digits or symbols).")
    if len(cleaned) < MIN_KEY_LENGTH:
        raise ValueError("Columnar key needs at least 2 letters — one column would not move anything.")
    return cleaned.upper()


def column_order(key: str) -> list[int]:
    """Column indices in the order they are read: alphabetical by key letter, ties left to right.

    >>> column_order("ZEBRAS")    # A is column 4, B is column 2, ...
    [4, 2, 1, 3, 5, 0]

    Raises:
        ValueError: if the key is not a word of at least 2 letters.
    """
    k = _clean_key(key)
    # Sorting by (letter, position) puts equal letters in left-to-right order.
    return sorted(range(len(k)), key=lambda i: (k[i], i))


def _ranks(order: list[int]) -> list[int]:
    """1-based reading rank of each column (the numbers written above the grid)."""
    ranks = [0] * len(order)
    for rank, column in enumerate(order, start=1):
        ranks[column] = rank
    return ranks


def encrypt(text: str, key: str) -> str:
    """Encrypt with columnar transposition under ``key``, padding the last row with X.

    >>> encrypt("WEAREDISCOVEREDFLEEATONCE", key="ZEBRAS")
    'EVLNXACDTXESEAXROFOXDEECXWIREE'

    Raises:
        ValueError: if the key is not a word of at least 2 letters.
    """
    order = column_order(key)
    columns = len(order)
    padded = text + PAD * (-len(text) % columns)
    # padded[c::columns] is column c of the grid, read top to bottom.
    return "".join(padded[c::columns] for c in order)


def decrypt(text: str, key: str) -> str:
    """Decrypt columnar transposition. The result still ends with any X padding.

    >>> decrypt("EVLNXACDTXESEAXROFOXDEECXWIREE", key="ZEBRAS")
    'WEAREDISCOVEREDFLEEATONCEXXXXX'

    Raises:
        ValueError: if the key is invalid, or the text length is not a
            multiple of the key length (a full grid).
    """
    order = column_order(key)
    columns = len(order)
    if len(text) % columns:
        raise ValueError(
            f"Columnar ciphertext length must be a multiple of the key length ({columns}) — "
            "encryption always fills a complete grid."
        )
    rows = len(text) // columns

    # The ciphertext is the columns one after another, in key order.
    grid_columns = [""] * columns
    for i, c in enumerate(order):
        grid_columns[c] = text[i * rows:(i + 1) * rows]
    return "".join(grid_columns[c][r] for r in range(rows) for c in range(columns))


def remove_padding(text: str, key: str) -> str:
    """Best guess at the original message: drop the X padding from the end.

    Encryption adds fewer X's than the key length, so at most (key length − 1)
    trailing X's are removed. A genuine X at the end of the message would also
    be removed.
    """
    columns = len(_clean_key(key))
    removed = 0
    while removed < columns - 1 and text.endswith(PAD):
        text = text[:-1]
        removed += 1
    return text


def explain(text: str, mode: str, key: str) -> list[dict]:
    """Explain a columnar transposition step by step.

    The grid steps hold ``{"key", "ranks", "rows"}`` where ``rows`` is a list
    of rows, each a list of single characters.

    Raises:
        ValueError: for an invalid mode, key or ciphertext length.
    """
    mode = check_mode(mode)
    k = _clean_key(key)
    order = column_order(k)
    ranks = _ranks(order)
    columns = len(k)

    key_step = step(
        "Key order",
        f"Number the key letters alphabetically (equal letters left to right): "
        f"{' '.join(k)} → {' '.join(str(r) for r in ranks)}.",
        [{"letter": letter, "column": c, "rank": ranks[c]} for c, letter in enumerate(k)],
    )

    if mode == "encrypt":
        padding = -len(text) % columns
        padded = text + PAD * padding
        output = encrypt(text, k)
        grid_text = padded
    else:
        output = decrypt(text, k)
        grid_text = output

    rows = [list(grid_text[i:i + columns]) for i in range(0, len(grid_text), columns)]
    grid = {"key": k, "ranks": ranks, "rows": rows}
    read_columns = [
        {"rank": rank, "column": c, "letter": k[c], "text": grid_text[c::columns]}
        for rank, c in enumerate(order, start=1)
    ]

    if mode == "encrypt":
        steps = [
            key_step,
            step(
                "Fill the grid row by row",
                f"Write the text in rows of {columns}. The last row is padded with "
                f"{padding} × {PAD}." if padding else f"Write the text in rows of {columns}.",
                grid,
            ),
            step("Read the columns in key order", "Read each column top to bottom, column 1 first.", read_columns),
            step("Result", "Join the columns.", {"output": output}),
        ]
    else:
        steps = [
            key_step,
            step(
                "Fill the columns in key order",
                f"The ciphertext is {columns} columns of {len(text) // columns} characters, "
                "in key order: cut it up and put each piece in its column.",
                read_columns,
            ),
            step("Read the grid row by row", "Read the rows from left to right.", grid),
            step(
                "Result",
                "The decrypted text still ends with the X padding. The cleaned version "
                "removes it — a best guess, because a genuine X at the end would also be removed.",
                {"output": output, "cleaned": remove_padding(output, k)},
            ),
        ]
    steps.append(step("Security", SECURITY_NOTE))
    return steps
