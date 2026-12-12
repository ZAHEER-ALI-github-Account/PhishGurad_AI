"""
Letter-frequency analysis (used to attack the Caesar cipher in Lab 05).

In normal English some letters are far more common than others
(E ≈ 12.7 %, T ≈ 9.1 %, ..., Z ≈ 0.07 %). A substitution cipher such as
Caesar only renames the letters, so this "fingerprint" survives encryption —
and that is exactly what lets an attacker break it.

The chi-squared (χ²) statistic measures how far a text's letter counts are
from the counts English would predict:

    χ² = Σ (observed_i − expected_i)² / expected_i      for i = A ... Z
    expected_i = N × p_i

where N is the number of letters in the text and p_i is the probability of
letter i in English. A lower χ² means the text looks more like English.
"""

from app.crypto.utils import ALPHABET, letters_only

#: Relative frequency (percent) of each letter in typical English text.
#: Source: standard English letter-frequency table (Lewand, 2000).
ENGLISH_FREQUENCIES: dict[str, float] = {
    "A": 8.167, "B": 1.492, "C": 2.782, "D": 4.253, "E": 12.702,
    "F": 2.228, "G": 2.015, "H": 6.094, "I": 6.966, "J": 0.153,
    "K": 0.772, "L": 4.025, "M": 2.406, "N": 6.749, "O": 7.507,
    "P": 1.929, "Q": 0.095, "R": 5.987, "S": 6.327, "T": 9.056,
    "U": 2.758, "V": 0.978, "W": 2.360, "X": 0.150, "Y": 1.974,
    "Z": 0.074,
}


def letter_counts(text: str) -> dict[str, int]:
    """Count how often each letter A–Z appears in ``text``.

    Counting ignores case, and anything that is not a letter is skipped. All 26
    letters are always present in the result, with 0 for letters not found.

    >>> letter_counts("Hello")["L"]
    2
    """
    counts = dict.fromkeys(ALPHABET, 0)
    for ch in letters_only(text):
        counts[ch] += 1
    return counts


def chi_squared(text: str) -> float:
    """Score how English-like ``text`` is with the chi-squared statistic.

    Lower is more English-like. Real English sentences usually score below
    about 100; random or wrongly decrypted letters score in the hundreds or more.

    Raises:
        ValueError: if the text contains no letters (there is nothing to score).
    """
    counts = letter_counts(text)
    n = sum(counts.values())
    if n == 0:
        raise ValueError("Text must contain at least one letter (A–Z) to analyse.")

    total = 0.0
    for letter, observed in counts.items():
        expected = n * ENGLISH_FREQUENCIES[letter] / 100
        total += (observed - expected) ** 2 / expected
    return total


#: Index of coincidence of typical English text.
ENGLISH_IC = 0.0667

#: Index of coincidence of uniformly random letters (1/26).
RANDOM_IC = 1 / 26


def index_of_coincidence(text: str) -> float:
    """Probability that two letters picked at random from ``text`` are the same.

        IC = Σ n_i (n_i − 1) / (N (N − 1))      for i = A ... Z

    where n_i is the count of letter i and N the total number of letters.
    English scores about 0.067 because some letters are very common; random
    letters score about 0.038 (1/26). A substitution cipher keeps the IC of
    its plaintext, but a polyalphabetic cipher such as Vigenère flattens it
    towards random — which is how its key length is found.

    Raises:
        ValueError: if the text has fewer than 2 letters.
    """
    counts = letter_counts(text)
    n = sum(counts.values())
    if n < 2:
        raise ValueError("Need at least 2 letters to compute the index of coincidence.")
    return sum(c * (c - 1) for c in counts.values()) / (n * (n - 1))
