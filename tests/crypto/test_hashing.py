"""Tests for hashing, avalanche, constant-time compare and HMAC (Labs 04, 09, 11)."""

import hashlib
import io
import os

import pytest

from app.crypto.modern import hashing

# B5 vectors — the Lab 11 manual code: hashlib.sha256(b"Hello").hexdigest()
SHA256_HELLO = "185f8db32271fe25f561a6fc938b2e264306ec304eda518007d1764826381969"
MD5_HELLO = "8b1a9953c4611296a827abf8c47804d7"

# Published digests of the empty string.
EMPTY_DIGESTS = {
    "md5": "d41d8cd98f00b204e9800998ecf8427e",
    "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "sha512": (
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
        "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
    ),
    "sha3_256": "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
    "blake2b": (
        "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419"
        "d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
    ),
}


class RecordingFile(io.BytesIO):
    """In-memory binary file that remembers the size of every read() call."""

    def __init__(self, data: bytes):
        super().__init__(data)
        self.read_sizes = []

    def read(self, size=-1):
        self.read_sizes.append(size)
        return super().read(size)


# --- hash_text ---------------------------------------------------------------

def test_sha256_vector():
    assert hashing.hash_text("Hello", "sha256")["hash"] == SHA256_HELLO


def test_md5_vector():
    assert hashing.hash_text("Hello", "md5")["hash"] == MD5_HELLO


def test_default_algorithm_is_sha256():
    assert hashing.hash_text("Hello")["hash"] == SHA256_HELLO


@pytest.mark.parametrize("algorithm, digest", EMPTY_DIGESTS.items())
def test_empty_string_vectors(algorithm, digest):
    assert hashing.hash_text("", algorithm)["hash"] == digest


@pytest.mark.parametrize("algorithm", hashing.ALGORITHMS)
def test_result_shape_and_digest_length(algorithm):
    result = hashing.hash_text("Hello", algorithm)
    assert set(result) == {"algorithm", "name", "hash", "bits", "broken", "security_note", "size"}
    assert result["algorithm"] == algorithm
    assert len(result["hash"]) * 4 == result["bits"]
    assert result["size"] == 5


@pytest.mark.parametrize("algorithm", ["md5", "sha1"])
def test_md5_and_sha1_flagged_broken(algorithm):
    result = hashing.hash_text("Hello", algorithm)
    assert result["broken"] is True
    assert "Educational — not secure" in result["security_note"]


@pytest.mark.parametrize("algorithm", ["sha256", "sha512", "sha3_256", "blake2b"])
def test_modern_algorithms_not_broken(algorithm):
    result = hashing.hash_text("Hello", algorithm)
    assert result["broken"] is False
    assert "not secure" not in result["security_note"]


@pytest.mark.parametrize("alias, algorithm", [("SHA-256", "sha256"), ("sha3-256", "sha3_256"),
                                              ("SHA3_256", "sha3_256"), (" MD5 ", "md5")])
def test_algorithm_name_aliases(alias, algorithm):
    assert hashing.hash_text("Hello", alias)["algorithm"] == algorithm


@pytest.mark.parametrize("bad", ["sha224", "crc32", "", "rot13"])
def test_unknown_algorithm_rejected(bad):
    with pytest.raises(ValueError):
        hashing.hash_text("Hello", bad)


def test_unicode_text_is_hashed_as_utf8():
    text = "سلام 🔐"
    assert hashing.hash_text(text)["hash"] == hashlib.sha256(text.encode("utf-8")).hexdigest()


def test_one_character_change_gives_different_hash():
    assert hashing.hash_text("Hello")["hash"] != hashing.hash_text("hello")["hash"]


# --- hash_file ---------------------------------------------------------------

@pytest.mark.parametrize("algorithm", hashing.ALGORITHMS)
def test_file_hash_equals_text_hash_for_same_bytes(algorithm):
    file_result = hashing.hash_file(io.BytesIO(b"Hello"), algorithm)
    assert file_result["hash"] == hashing.hash_text("Hello", algorithm)["hash"]
    assert file_result["size"] == 5


def test_hash_file_streams_in_64kb_chunks():
    data = os.urandom(3 * hashing.CHUNK_SIZE + 123)
    fileobj = RecordingFile(data)
    result = hashing.hash_file(fileobj, "sha256")
    assert result["hash"] == hashlib.sha256(data).hexdigest()
    assert result["size"] == len(data)
    assert fileobj.read_sizes and all(size == 64 * 1024 for size in fileobj.read_sizes)


def test_hash_real_file_on_disk(tmp_path):
    path = tmp_path / "sample.bin"
    data = b"PhishGuard AI\n" * 10_000
    path.write_bytes(data)
    with path.open("rb") as f:
        assert hashing.hash_file(f)["hash"] == hashlib.sha256(data).hexdigest()


def test_hash_file_rejects_text_mode():
    with pytest.raises(ValueError):
        hashing.hash_file(io.StringIO("Hello"))


def test_hash_bytes_matches_hash_text():
    assert hashing.hash_bytes(b"Hello")["hash"] == SHA256_HELLO


# --- compare -----------------------------------------------------------------

def test_compare_equal_digests():
    assert hashing.compare(SHA256_HELLO, SHA256_HELLO) is True


def test_compare_ignores_case_and_spaces():
    assert hashing.compare(f"  {SHA256_HELLO.upper()} ", SHA256_HELLO) is True


@pytest.mark.parametrize("other", [MD5_HELLO, SHA256_HELLO[:-1] + "0", SHA256_HELLO[:-1], "", "ñ"])
def test_compare_different_digests(other):
    assert hashing.compare(SHA256_HELLO, other) is False


# --- avalanche ---------------------------------------------------------------

def test_avalanche_hello_vs_hello_lowercase():
    result = hashing.avalanche("Hello", "hello")
    assert result["hash_a"] == SHA256_HELLO
    assert result["total_bits"] == 256
    assert 30 <= result["percent"] <= 70
    assert result["differing_bits"] == result["diff_bits"].count("1")
    assert len(result["diff_bits"]) == 256
    assert result["percent"] == round(100 * result["differing_bits"] / 256, 2)
    # "H" (0x48) and "h" (0x68) differ in exactly one bit.
    assert result["input_differing_bits"] == 1


def test_avalanche_identical_inputs():
    result = hashing.avalanche("same", "same")
    assert result["differing_bits"] == 0
    assert result["percent"] == 0
    assert result["input_differing_bits"] == 0


def test_avalanche_inputs_of_different_length():
    assert hashing.avalanche("Hello", "Hello!")["input_differing_bits"] is None


# --- HMAC --------------------------------------------------------------------

def test_hmac_rfc4231_vector():
    # RFC 4231, test case 2.
    mac = hashing.hmac_create("what do ya want for nothing?", "Jefe")
    assert mac == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"


def test_hmac_verify_correct_message_and_key():
    mac = hashing.hmac_create("Transfer 100 PKR to Ali", "shared-secret")
    assert hashing.hmac_verify("Transfer 100 PKR to Ali", "shared-secret", mac) is True


def test_hmac_verify_modified_message():
    mac = hashing.hmac_create("Transfer 100 PKR to Ali", "shared-secret")
    assert hashing.hmac_verify("Transfer 900 PKR to Ali", "shared-secret", mac) is False


def test_hmac_verify_wrong_key():
    mac = hashing.hmac_create("Transfer 100 PKR to Ali", "shared-secret")
    assert hashing.hmac_verify("Transfer 100 PKR to Ali", "wrong-secret", mac) is False


@pytest.mark.parametrize("bad_mac", ["", "zz", "0" * 64, None, 123])
def test_hmac_verify_malformed_tag_returns_false(bad_mac):
    assert hashing.hmac_verify("message", "key", bad_mac) is False


def test_hmac_accepts_bytes():
    assert hashing.hmac_create(b"message", b"key") == hashing.hmac_create("message", "key")


def test_hmac_empty_key_rejected():
    with pytest.raises(ValueError):
        hashing.hmac_create("message", "")
    with pytest.raises(ValueError):
        hashing.hmac_verify("message", "", "00")
