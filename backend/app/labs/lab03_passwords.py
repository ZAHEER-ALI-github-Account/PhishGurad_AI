"""
Lab 03 — Password Security and Authentication.

Three tools:

1. ``analyze`` — how strong is a password?
     entropy = length × log2(pool size)
   where the pool is the number of possible characters (26 lowercase + 26
   uppercase + 10 digits + 33 symbols). Then real-world checks lower it: is it
   on a common-password list, or built from a predictable pattern? Finally the
   time to crack it at 10¹⁰ guesses per second (a modern GPU rig attacking a
   fast hash).

2. ``hash_demo`` — why passwords must be stored with a SLOW, SALTED hash.
   MD5 and SHA-256 give the same output every time (so one precomputed table
   cracks every user with that password) and run billions of times per second.
   A salt makes every hash unique; bcrypt and Argon2id are also slow on purpose.

3. ``generate_password`` / ``generate_passphrase`` — strong random passwords.
   Every random choice comes from Python's ``secrets`` module, which uses the
   operating system's cryptographically secure generator (rule R4). The
   ``random`` module must never be used for passwords: its output can be predicted.

Nothing here stores or logs a password (rule R5).
"""

import hashlib
import math
import re
import secrets
import string
import time
from functools import lru_cache

import bcrypt
from argon2 import PasswordHasher

from app.config import DATASETS_DIR

GUESSES_PER_SECOND = 10**10

#: Number of possible characters in each character class.
POOLS = {"lowercase": 26, "uppercase": 26, "digits": 10, "symbols": 33}
#: Rough allowance for characters outside ASCII (é, س, emoji, ...).
OTHER_POOL = 100
SYMBOLS = string.punctuation + " "   # 32 punctuation marks + space = 33

SCORE_LABELS = ("Very weak", "Weak", "Fair", "Strong", "Very strong")
#: Effective-entropy thresholds (bits) for scores 1, 2, 3 and 4.
SCORE_THRESHOLDS = (28, 36, 60, 80)
#: How many bits each predictable pattern is assumed to save an attacker.
PATTERN_PENALTY_BITS = 10

MIN_GENERATED_LENGTH, MAX_GENERATED_LENGTH = 8, 128
MIN_WORDS, MAX_WORDS = 4, 12
SEPARATORS = ("-", " ", ".", "_", "")

#: Leet-speak substitutions undone before checking the common list (P@ssw0rd → password).
_LEET = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "!": "i", "0": "o", "$": "s", "5": "s", "7": "t", "+": "t"})
_KEYBOARD_ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890")
_SECONDS = (
    ("century", 100 * 365.25 * 86400),
    ("year", 365.25 * 86400),
    ("day", 86400),
    ("hour", 3600),
    ("minute", 60),
    ("second", 1),
)


# --- Data files --------------------------------------------------------------

def _read_list(filename: str) -> list[str]:
    path = DATASETS_DIR / filename
    lines = path.read_text(encoding="utf-8").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.startswith("#")]


@lru_cache(maxsize=1)
def common_passwords() -> frozenset[str]:
    """The common-password list (lowercase), loaded once from datasets/common_passwords.txt."""
    return frozenset(line.lower() for line in _read_list("common_passwords.txt"))


@lru_cache(maxsize=1)
def wordlist() -> tuple[str, ...]:
    """Passphrase words, loaded once from datasets/wordlist.txt."""
    return tuple(sorted(set(_read_list("wordlist.txt"))))


def is_common_password(password: str) -> bool:
    """True if the password (ignoring case) is on the common-password list."""
    return password.lower() in common_passwords()


# --- Analyzer ----------------------------------------------------------------

def character_classes(password: str) -> dict[str, bool]:
    """Which kinds of characters the password uses."""
    return {
        "lowercase": any(c in string.ascii_lowercase for c in password),
        "uppercase": any(c in string.ascii_uppercase for c in password),
        "digits": any(c in string.digits for c in password),
        "symbols": any(c in SYMBOLS for c in password),
        "other": any(not c.isascii() for c in password),
    }


def pool_size(classes: dict[str, bool]) -> int:
    """How many different characters an attacker must consider for each position."""
    size = sum(POOLS[name] for name in POOLS if classes[name])
    return size + (OTHER_POOL if classes["other"] else 0)


def _has_sequence(text: str) -> bool:
    """Three letters or digits in a row going up or down by one: abc, cba, 123, 987."""
    for a, b, c in zip(text, text[1:], text[2:]):
        if a.isalnum() and b.isalnum() and c.isalnum():
            step = ord(b) - ord(a)
            if step in (1, -1) and ord(c) - ord(b) == step:
                return True
    return False


def _has_keyboard_run(text: str) -> bool:
    """Three neighbouring keys from one keyboard row, either direction: qwe, dsa, 890."""
    for row in _KEYBOARD_ROWS:
        for i in range(len(row) - 2):
            run = row[i:i + 3]
            if run in text or run[::-1] in text:
                return True
    return False


def find_patterns(password: str) -> list[str]:
    """Predictable patterns attackers try first, as human-readable findings."""
    lower = password.lower()
    common = common_passwords()
    found = []
    if re.search(r"(.)\1\1", password):
        found.append("Repeated characters (like 'aaa' or '111').")
    if _has_sequence(lower):
        found.append("An alphabet or number sequence (like 'abc' or '123').")
    if _has_keyboard_run(lower):
        found.append("A keyboard pattern (like 'qwe' or 'asd').")
    if re.search(r"(19|20)\d\d", password):
        found.append("Looks like a year — years are among the first things attackers try.")
    if password.isdigit():
        found.append("Only digits.")
    elif password.isalpha():
        found.append("Only letters.")
    base = re.sub(r"[\d\W_]+$", "", lower)
    if base and base != lower and base in common:
        found.append("A common password with numbers or symbols added at the end.")
    leet = lower.translate(_LEET)
    if leet != lower and leet in common:
        found.append("A common password with letters swapped for look-alike symbols (like 'P@ssw0rd').")
    return found


def format_duration(seconds: float) -> str:
    """Human-readable time: 0.2 → "instantly", 5400 → "2 hours", 3e15 → "951 thousand centuries"."""
    if seconds < 1:
        return "instantly"
    for unit, size in _SECONDS:
        if seconds >= size:
            value = seconds / size
            if unit == "century" and value >= 1000:
                for word, scale in (("billion", 1e9), ("million", 1e6), ("thousand", 1e3)):
                    if value >= scale:
                        return f"{value / scale:,.0f} {word} centuries" if value < 1e12 else "more than a trillion centuries"
            plural = unit if round(value) == 1 else ("centuries" if unit == "century" else f"{unit}s")
            return f"{value:,.0f} {plural}"
    return "instantly"


def _suggestions(length: int, classes: dict[str, bool], common: bool, patterns: list[str]) -> list[str]:
    tips = []
    if common:
        tips.append("Never use a password from a common-password list — attackers try these first.")
    if length < 12:
        tips.append("Make it longer: at least 12–16 characters. Length adds the most strength.")
    missing = [name for name in ("lowercase", "uppercase", "digits", "symbols") if not classes[name]]
    if missing and length < 20:
        tips.append(f"Mix in {', '.join(missing)} to enlarge the character pool.")
    if patterns:
        tips.append("Avoid predictable patterns such as sequences, repeats, years and keyboard runs.")
    if not tips:
        tips.append("Strong. Use it for one account only, and keep it in a password manager.")
    return tips


def analyze(password: str) -> dict:
    """Score a password from 0 (very weak) to 4 (very strong) and explain why.

    Returns length, character classes, pool size, entropy (length × log2(pool)),
    effective entropy after pattern penalties, the common-list result, patterns
    found, score and label, estimated crack time at 10¹⁰ guesses per second,
    and suggestions.

    Raises:
        ValueError: for an empty password.
    """
    if not password:
        raise ValueError("Enter a password to analyse.")
    length = len(password)
    classes = character_classes(password)
    pool = pool_size(classes)
    entropy = length * math.log2(pool)
    common = is_common_password(password)
    patterns = find_patterns(password)

    if common:
        # On the list: an attacker finds it within the first few hundred guesses.
        effective = math.log2(len(common_passwords()))
    else:
        effective = max(0.0, entropy - PATTERN_PENALTY_BITS * len(patterns))
        if any("common password" in p for p in patterns):
            effective = min(effective, 20.0)

    score = sum(effective >= threshold for threshold in SCORE_THRESHOLDS)
    if common:
        score = 0
    elif length < 8:
        score = min(score, 1)

    # On average an attacker searches half of all possibilities before finding it.
    seconds = (2 ** effective) / 2 / GUESSES_PER_SECOND
    return {
        "length": length,
        "classes": classes,
        "pool_size": pool,
        "entropy_bits": round(entropy, 1),
        "effective_bits": round(effective, 1),
        "common": common,
        "patterns": patterns,
        "score": score,
        "label": SCORE_LABELS[score],
        "crack_time_seconds": seconds,
        "crack_time": format_duration(seconds),
        "guesses_per_second": GUESSES_PER_SECOND,
        "suggestions": _suggestions(length, classes, common, patterns),
    }


# --- Hashing demo ------------------------------------------------------------

def _timed(func) -> tuple[str, float]:
    start = time.perf_counter()
    value = func()
    return value, round((time.perf_counter() - start) * 1000, 3)


def hash_demo(password: str, bcrypt_rounds: int = 12) -> dict:
    """Hash the same password twice with five methods and time them.

    Unsalted hashes (MD5, SHA-256) come out identical both times — one lookup
    table cracks everyone using that password. Salted hashes come out different
    every time, and bcrypt / Argon2id are deliberately slow.

    Returns ``{"rows": [...], "bcrypt_truncated": bool}``; each row has
    algorithm, name, hash, second_hash, same_both_times, salted, slow_by_design,
    ms (time for one hash) and note.

    Raises:
        ValueError: for an empty password.
    """
    if not password:
        raise ValueError("Enter a password to hash.")
    data = password.encode("utf-8")

    def salted_sha256() -> str:
        salt = secrets.token_bytes(16)
        return f"{salt.hex()}${hashlib.sha256(salt + data).hexdigest()}"

    # bcrypt only reads the first 72 bytes of a password (version 5 refuses longer input).
    bcrypt_input = data[:72]
    argon2 = PasswordHasher()   # Argon2id, 64 MiB memory, 3 iterations, 4 lanes

    methods = [
        ("md5", "MD5", lambda: hashlib.md5(data, usedforsecurity=False).hexdigest(), False, False,
         "Broken and extremely fast — never use it for passwords."),
        ("sha256", "SHA-256", lambda: hashlib.sha256(data).hexdigest(), False, False,
         "A good hash, but fast and unsalted: billions of guesses per second, and the same password always gives the same hash."),
        ("sha256-salted", "Salted SHA-256", salted_sha256, True, False,
         "A random salt makes every hash different, defeating precomputed tables — but it is still fast to guess."),
        ("bcrypt", f"bcrypt (cost {bcrypt_rounds})",
         lambda: bcrypt.hashpw(bcrypt_input, bcrypt.gensalt(rounds=bcrypt_rounds)).decode("ascii"), True, True,
         "Salted and slow on purpose; the cost factor doubles the work each step."),
        ("argon2id", "Argon2id", lambda: argon2.hash(password), True, True,
         "Salted, slow AND memory-hard (64 MiB per guess) — the current recommendation, used for PhishGuard logins."),
    ]

    rows = []
    for algorithm, name, func, salted, slow, note in methods:
        first, ms = _timed(func)
        second = func()
        rows.append({
            "algorithm": algorithm, "name": name, "hash": first, "second_hash": second,
            "same_both_times": first == second, "salted": salted, "slow_by_design": slow, "ms": ms, "note": note,
        })
    return {"rows": rows, "bcrypt_truncated": len(data) > 72}


# --- Generators ----------------------------------------------------------------

def _secure_shuffle(items: list) -> None:
    """Fisher–Yates shuffle driven by secrets.randbelow (no `random` module)."""
    for i in range(len(items) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        items[i], items[j] = items[j], items[i]


def generate_password(length: int = 16, lowercase: bool = True, uppercase: bool = True,
                      digits: bool = True, symbols: bool = True) -> dict:
    """Generate a random password with the chosen character types, using ``secrets``.

    At least one character of every chosen type is included, the rest are drawn
    from all chosen types, and the result is shuffled — all with ``secrets``.

    Returns ``{"password", "length", "alphabet_size", "entropy_bits"}``.

    Raises:
        ValueError: if length is outside 8–128 or no character type is chosen.
    """
    if isinstance(length, bool) or not isinstance(length, int) or not MIN_GENERATED_LENGTH <= length <= MAX_GENERATED_LENGTH:
        raise ValueError(f"Length must be from {MIN_GENERATED_LENGTH} to {MAX_GENERATED_LENGTH}.")
    chosen = [chars for enabled, chars in (
        (lowercase, string.ascii_lowercase),
        (uppercase, string.ascii_uppercase),
        (digits, string.digits),
        (symbols, string.punctuation),
    ) if enabled]
    if not chosen:
        raise ValueError("Choose at least one character type.")

    alphabet = "".join(chosen)
    chars = [secrets.choice(group) for group in chosen]
    chars += [secrets.choice(alphabet) for _ in range(length - len(chars))]
    _secure_shuffle(chars)
    return {
        "password": "".join(chars),
        "length": length,
        "alphabet_size": len(alphabet),
        "entropy_bits": round(length * math.log2(len(alphabet)), 1),
    }


def generate_passphrase(words: int = 7, separator: str = "-") -> dict:
    """Generate a passphrase of random words from the word list, using ``secrets.choice``.

    Each word adds log2(word-list size) bits, so 7 words from ~800 give ~67 bits
    while staying easy to type and remember.

    Returns ``{"password", "words", "wordlist_size", "entropy_bits"}``.

    Raises:
        ValueError: for a word count outside 4–12 or an unsupported separator.
    """
    if isinstance(words, bool) or not isinstance(words, int) or not MIN_WORDS <= words <= MAX_WORDS:
        raise ValueError(f"Number of words must be from {MIN_WORDS} to {MAX_WORDS}.")
    if separator not in SEPARATORS:
        raise ValueError("Separator must be one of: '-', ' ', '.', '_' or none.")
    pool = wordlist()
    phrase = separator.join(secrets.choice(pool) for _ in range(words))
    return {
        "password": phrase,
        "words": words,
        "wordlist_size": len(pool),
        "entropy_bits": round(words * math.log2(len(pool)), 1),
    }
