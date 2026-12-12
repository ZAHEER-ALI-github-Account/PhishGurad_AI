"""Tests for the password-security lab (Lab 03): analyzer, hashing demo and generators."""

import ast
import hashlib
import math
import secrets
import string
from pathlib import Path

import bcrypt
import pytest
from argon2 import PasswordHasher

from app.labs import lab03_passwords as lab03
from app.security.passwords import password_problems

STRONG_16 = "T7#kq!Vz2@Lm9$Rw"
APP_DIR = Path(lab03.__file__).resolve().parents[1]


# --- Analyzer ----------------------------------------------------------------

def test_password_is_scored_weak():
    result = lab03.analyze("password")
    assert result["common"] is True
    assert result["score"] == 0 and result["label"] == "Very weak"
    assert result["crack_time"] == "instantly"


def test_16_char_mixed_password_is_strong():
    result = lab03.analyze(STRONG_16)
    assert result["length"] == 16
    assert result["classes"] == {"lowercase": True, "uppercase": True, "digits": True, "symbols": True, "other": False}
    assert result["pool_size"] == 95
    assert result["score"] == 4 and result["label"] == "Very strong"
    assert result["patterns"] == []
    assert "centuries" in result["crack_time"]


def test_entropy_is_length_times_log2_pool():
    result = lab03.analyze("Tr0ub4dor&3")
    assert result["pool_size"] == 26 + 26 + 10 + 33
    assert result["entropy_bits"] == round(11 * math.log2(95), 1)


@pytest.mark.parametrize("password, fragment", [
    ("P@ssw0rd", "look-alike"),           # leet variant of a common password (also on the list itself)
    ("Sunshine2024!", "year"),
    ("abcxyz123", "sequence"),
    ("zzz-Kite-Moon", "Repeated"),
    ("qwe-Tulip-88", "keyboard"),
    ("dragon!!77", "added at the end"),
])
def test_patterns_are_detected(password, fragment):
    patterns = " ".join(lab03.analyze(password)["patterns"])
    assert fragment.lower() in patterns.lower()


def test_variants_of_common_passwords_score_low():
    assert lab03.analyze("Monkey123!")["score"] <= 1
    assert lab03.analyze("Pa55w0rd")["score"] <= 1


def test_short_passwords_capped_at_weak():
    assert lab03.analyze("Xq7#vB2")["score"] <= 1


def test_common_check_ignores_case():
    assert lab03.analyze("PASSWORD")["common"] is True
    assert lab03.analyze("PaKiStAn123")["common"] is True


def test_non_ascii_characters_count():
    result = lab03.analyze("سلام123")
    assert result["classes"]["other"] is True and result["classes"]["digits"] is True
    assert result["pool_size"] == 10 + lab03.OTHER_POOL


def test_crack_time_uses_10_billion_guesses_per_second():
    result = lab03.analyze("Kq7#vB2x")
    assert result["patterns"] == [] and result["pool_size"] == 95
    # 95^8 possible 8-character passwords; on average half are tried before the right one.
    expected = 95**8 / 2 / 1e10
    assert result["guesses_per_second"] == 10**10
    assert result["crack_time_seconds"] == pytest.approx(expected, rel=1e-9)
    assert result["crack_time"] == "4 days"


@pytest.mark.parametrize("seconds, text", [
    (0.5, "instantly"), (1, "1 second"), (90, "2 minutes"), (7200, "2 hours"), (86400 * 3, "3 days"),
    (365.25 * 86400 * 5, "5 years"), (365.25 * 86400 * 250, "2 centuries"),
    (365.25 * 86400 * 100 * 5000, "5 thousand centuries"),
])
def test_format_duration(seconds, text):
    assert lab03.format_duration(seconds) == text


def test_analyze_needs_a_password():
    with pytest.raises(ValueError):
        lab03.analyze("")


def test_suggestions_are_given():
    assert any("common" in tip for tip in lab03.analyze("password")["suggestions"])
    assert lab03.analyze(STRONG_16)["suggestions"]


# --- Hashing demo ------------------------------------------------------------

@pytest.fixture(scope="module")
def demo():
    return lab03.hash_demo("Hello", bcrypt_rounds=4)   # low bcrypt cost keeps the test fast


def test_hash_demo_rows(demo):
    assert [row["algorithm"] for row in demo["rows"]] == ["md5", "sha256", "sha256-salted", "bcrypt", "argon2id"]
    rows = {row["algorithm"]: row for row in demo["rows"]}
    assert rows["md5"]["hash"] == hashlib.md5(b"Hello").hexdigest()
    assert rows["sha256"]["hash"] == "185f8db32271fe25f561a6fc938b2e264306ec304eda518007d1764826381969"
    assert all(row["ms"] >= 0 for row in demo["rows"])


def test_unsalted_hashes_repeat_salted_hashes_differ(demo):
    rows = {row["algorithm"]: row for row in demo["rows"]}
    assert rows["md5"]["same_both_times"] and rows["sha256"]["same_both_times"]
    for name in ("sha256-salted", "bcrypt", "argon2id"):
        assert rows[name]["salted"] is True
        assert rows[name]["same_both_times"] is False
        assert rows[name]["hash"] != rows[name]["second_hash"]


def test_demo_hashes_are_real_and_verifiable(demo):
    rows = {row["algorithm"]: row for row in demo["rows"]}
    assert bcrypt.checkpw(b"Hello", rows["bcrypt"]["hash"].encode())
    assert PasswordHasher().verify(rows["argon2id"]["hash"], "Hello")
    salt, digest = rows["sha256-salted"]["hash"].split("$")
    assert hashlib.sha256(bytes.fromhex(salt) + b"Hello").hexdigest() == digest


def test_hash_demo_flags_bcrypt_72_byte_limit():
    assert lab03.hash_demo("a" * 80, bcrypt_rounds=4)["bcrypt_truncated"] is True


# --- Generators (must use `secrets`) -------------------------------------------

def test_generated_password_length_and_classes():
    for _ in range(50):
        result = lab03.generate_password(16)
        password = result["password"]
        assert len(password) == 16
        assert any(c in string.ascii_lowercase for c in password)
        assert any(c in string.ascii_uppercase for c in password)
        assert any(c in string.digits for c in password)
        assert any(c in string.punctuation for c in password)
    assert result["entropy_bits"] == round(16 * math.log2(94), 1)


def test_generated_password_uses_only_chosen_classes():
    for _ in range(30):
        password = lab03.generate_password(12, uppercase=False, symbols=False)["password"]
        assert set(password) <= set(string.ascii_lowercase + string.digits)


def test_generated_passwords_are_unique():
    assert len({lab03.generate_password(16)["password"] for _ in range(200)}) == 200


@pytest.mark.parametrize("kwargs", [{"length": 7}, {"length": 129}, {"length": "16"},
                                    {"lowercase": False, "uppercase": False, "digits": False, "symbols": False}])
def test_generator_rejects_bad_options(kwargs):
    with pytest.raises(ValueError):
        lab03.generate_password(**kwargs)


def test_passphrase():
    result = lab03.generate_passphrase(words=7, separator="-")
    parts = result["password"].split("-")
    assert len(parts) == 7
    assert set(parts) <= set(lab03.wordlist())
    assert result["entropy_bits"] == round(7 * math.log2(len(lab03.wordlist())), 1)
    assert result["entropy_bits"] > 60


@pytest.mark.parametrize("kwargs", [{"words": 3}, {"words": 13}, {"separator": "+"}])
def test_passphrase_rejects_bad_options(kwargs):
    with pytest.raises(ValueError):
        lab03.generate_passphrase(**kwargs)


def test_generators_draw_from_the_secrets_module(monkeypatch):
    calls = {"choice": 0, "randbelow": 0}
    real_choice, real_randbelow = secrets.choice, secrets.randbelow

    def counting_choice(seq):
        calls["choice"] += 1
        return real_choice(seq)

    def counting_randbelow(n):
        calls["randbelow"] += 1
        return real_randbelow(n)

    monkeypatch.setattr(lab03.secrets, "choice", counting_choice)
    monkeypatch.setattr(lab03.secrets, "randbelow", counting_randbelow)
    lab03.generate_password(20)
    assert calls["choice"] == 20                 # every character comes from secrets.choice
    assert calls["randbelow"] == 19              # the shuffle uses secrets.randbelow
    calls["choice"] = 0
    lab03.generate_passphrase(words=6)
    assert calls["choice"] == 6


def test_no_module_in_the_app_imports_random():
    offenders = []
    files = list(APP_DIR.rglob("*.py"))
    assert any(p.name == "lab03_passwords.py" for p in files)
    for path in files:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            offenders += [f"{path.name}: {n}" for n in names if n.split(".")[0] == "random"]
    assert offenders == []


# --- Data files and password policy -------------------------------------------

def test_data_files_load():
    assert len(lab03.common_passwords()) >= 300
    assert {"123456", "password", "qwerty"} <= lab03.common_passwords()
    assert len(lab03.wordlist()) >= 700
    assert all(word.isalpha() and word.islower() for word in lab03.wordlist())


@pytest.mark.parametrize("password, ok", [
    ("Correct-Horse-Battery-42", True),
    ("short1!", False),
    ("iloveyou", False),
    ("password123", False),
])
def test_account_password_policy(password, ok):
    assert (password_problems(password, "someone") == []) is ok


def test_policy_rejects_username_inside_password():
    assert password_problems("ayesha-Strong-Pass-1", "ayesha")
