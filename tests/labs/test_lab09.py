"""Tests for Lab 09 — the static malware file scanner.

The EICAR test string only ever exists in memory here: it comes from
``lab09_malware.eicar_bytes()``, never from a file on disk.
"""

import io
import math
import os
import zipfile
from pathlib import Path

import numpy as np
import pytest
from PIL import Image

from app.crypto.analysis.entropy import shannon
from app.labs import lab09_malware as mw

ROOT = Path(__file__).resolve().parents[2]
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
EICAR_MD5 = "44d88612fea8a8f36de82e1278abb02f"
DEMO_SAMPLE = b"PhishGuard AI harmless known-bad sample for the Lab 09 hash check\n"
CHECK_IDS = ["hash", "signature", "extension", "double_extension", "rtl_override", "disguised", "entropy"]


def status(result: dict, check_id: str) -> str:
    return next(c["status"] for c in result["checks"] if c["id"] == check_id)


def fake_pe(size: int = 512) -> bytes:
    """Just the headers of a Windows program ("MZ" … "PE\\0\\0"); it cannot run."""
    header = bytearray(size)
    header[:2] = b"MZ"
    header[0x3C:0x40] = (0x80).to_bytes(4, "little")
    header[0x80:0x84] = b"PE\x00\x00"
    return bytes(header)


# --- EICAR ---------------------------------------------------------------------

def test_eicar_is_built_in_memory_with_the_known_hashes():
    data = mw.eicar_bytes()
    assert len(data) == 68 and data.startswith(b"X5O!P%@AP")
    assert mw.file_hashes(data) == {"sha256": EICAR_SHA256, "md5": EICAR_MD5}


def test_eicar_is_malicious():
    result = mw.scan(mw.eicar_bytes(), "eicar.txt")
    assert result["verdict"] == "Malicious"
    assert status(result, "hash") == "malicious"
    assert status(result, "signature") == "malicious"
    assert "byte 0" in next(c for c in result["checks"] if c["id"] == "signature")["detail"]


def test_eicar_signature_found_inside_a_bigger_file():
    data = b"harmless header text\n" + mw.eicar_bytes() + b"\n"
    result = mw.scan(data, "notes.txt")
    assert result["verdict"] == "Malicious"
    assert status(result, "hash") == "pass"           # different file, different hash …
    assert status(result, "signature") == "malicious"  # … but the signature still matches


def test_eicar_hashes_are_in_the_known_bad_list():
    bad = mw.known_bad_hashes()
    assert EICAR_SHA256 in bad and EICAR_MD5 in bad


def project_files():
    """Every source / data file of the project, plus compiled .pyc files and the frontend build."""
    for folder in ("backend/app", "tests", "datasets", "frontend/src", "frontend/dist"):
        base = ROOT / folder
        if base.exists():
            yield from (p for p in base.rglob("*") if p.is_file())
    yield from (p for p in ROOT.glob("*") if p.is_file())


def test_the_eicar_string_is_never_written_to_any_project_file():
    needle = mw.eicar_bytes()
    files = list(project_files())
    assert any(p.suffix == ".pyc" and "lab09_malware" in p.name for p in files)  # compiled code checked too
    offenders = [str(p.relative_to(ROOT)) for p in files if needle in p.read_bytes()]
    assert offenders == []


def test_no_raw_bidi_control_characters_in_source_files():
    """Trojan Source (CVE-2021-42574): an invisible U+202E in code makes it display differently
    from how it runs — so the source always writes these characters as escapes like \\u202e."""
    suffixes = {".py", ".js", ".jsx", ".css", ".html", ".md", ".txt", ".json"}
    files = [p for p in project_files() if p.suffix in suffixes and "dist" not in p.relative_to(ROOT).parts]
    assert any(p.suffix == ".jsx" for p in files)   # the frontend is checked too
    offenders = [str(p.relative_to(ROOT)) for p in files
                 if any(ch in mw.BIDI_CONTROLS for ch in p.read_text(encoding="utf-8", errors="replace"))]
    assert offenders == []


# --- spec cases ------------------------------------------------------------------

def test_double_extension_is_suspicious():
    result = mw.scan(b"%PDF-1.7 not really a pdf", "invoice.pdf.exe")
    assert result["verdict"] == "Suspicious"
    assert status(result, "double_extension") == "suspicious"
    assert status(result, "extension") == "suspicious"
    assert result["extension"] == ".exe"


def test_plain_text_is_clean():
    result = mw.scan(b"Meeting notes: lab 09 covers antivirus and malware.\n" * 50, "notes.txt")
    assert result["verdict"] == "Clean"
    assert result["reasons"] == []
    assert [c["id"] for c in result["checks"]] == CHECK_IDS
    assert all(c["status"] == "pass" for c in result["checks"])
    assert result["detected_type"] == "Text"


def test_hash_in_list_is_malicious():
    result = mw.scan(DEMO_SAMPLE, "sample.txt")
    assert result["verdict"] == "Malicious"
    assert status(result, "hash") == "malicious"
    assert status(result, "signature") == "pass"
    assert "PhishGuard demo sample" in result["reasons"][0]["detail"]


def test_md5_match_and_bad_lines_in_the_hash_file(tmp_path, monkeypatch):
    listing = tmp_path / "bad_hashes.txt"
    listing.write_text(
        "# comment\n\n"
        f"{mw.file_hashes(b'payload')['md5'].upper()}  Old MD5 entry\n"
        "not-a-hash  ignored\n"
        "abc123  too short, ignored\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(mw, "BAD_HASHES_FILE", listing)
    mw.known_bad_hashes.cache_clear()
    try:
        assert len(mw.known_bad_hashes()) == 1
        assert mw.scan(b"payload", "a.bin")["verdict"] == "Malicious"
    finally:
        mw.known_bad_hashes.cache_clear()


# --- extensions -------------------------------------------------------------------

@pytest.mark.parametrize("ext", [".exe", ".bat", ".cmd", ".scr", ".js", ".vbs", ".ps1"])
def test_every_risky_extension_is_suspicious(ext):
    result = mw.scan(b"echo hello", f"tool{ext}")
    assert result["verdict"] == "Suspicious" and status(result, "extension") == "suspicious"


@pytest.mark.parametrize("name", ["SETUP.EXE", "evil.exe.", "evil.exe . .", "C:\\Users\\me\\Downloads\\evil.exe",
                                  "../../evil.exe"])
def test_extension_is_found_whatever_the_case_path_or_trailing_dots(name):
    result = mw.scan(b"x", name)
    assert result["extension"] == ".exe" and result["verdict"] == "Suspicious"
    assert "/" not in result["file_name"] and "\\" not in result["file_name"]


def test_double_extension_hidden_by_spaces():
    result = mw.scan(b"x", "Invoice.PDF" + " " * 30 + ".exe")
    detail = next(c for c in result["checks"] if c["id"] == "double_extension")["detail"]
    assert status(result, "double_extension") == "suspicious" and "spaces" in detail


def test_normal_dotted_names_are_not_double_extensions():
    assert status(mw.scan(b"x", "jquery.min.js"), "double_extension") == "pass"
    assert mw.scan(b"x", "backup.tar.gz")["verdict"] == "Clean"


# --- right-to-left override -----------------------------------------------------------

def test_rtl_override_trick_is_detected():
    name = "invoice\u202efdp.exe"            # shown on screen as "invoiceexe.pdf"
    result = mw.scan(b"x", name)
    assert result["verdict"] == "Suspicious"
    assert status(result, "rtl_override") == "suspicious"
    assert result["apparent_name"] == "invoiceexe.pdf"
    assert result["file_name"] == "invoice[U+202E]fdp.exe"
    assert result["extension"] == ".exe"
    assert "U+202E" in next(c for c in result["checks"] if c["id"] == "rtl_override")["detail"]


def test_rtl_override_alone_is_suspicious_even_with_a_harmless_extension():
    result = mw.scan(b"just text", "photo\u202egpj.txt")
    assert result["apparent_name"] == "phototxt.jpg"
    assert result["verdict"] == "Suspicious"
    assert status(result, "extension") == "pass"


def test_other_bidi_controls_are_detected():
    result = mw.scan(b"x", "report\u2067fdp.txt")
    assert status(result, "rtl_override") == "suspicious" and result["apparent_name"] is None
    assert "[U+2067]" in result["file_name"]


def test_apparent_name_stops_at_pop_directional_formatting():
    assert mw.apparent_name("a\u202ecba\u202cd.txt") == "aabcd.txt"
    assert mw.apparent_name("plain.txt") == "plain.txt"


# --- disguised programs -------------------------------------------------------------

def test_windows_program_disguised_as_a_pdf_is_suspicious():
    result = mw.scan(fake_pe(), "report.pdf")
    assert result["verdict"] == "Suspicious"
    assert status(result, "disguised") == "suspicious"
    assert result["detected_type"] == "Windows program (PE / EXE)"


def test_windows_program_with_exe_name_is_not_disguised():
    result = mw.scan(fake_pe(), "setup.exe")
    assert status(result, "disguised") == "pass" and status(result, "extension") == "suspicious"


def test_text_starting_with_mz_is_not_a_program():
    result = mw.scan(b"MZ is a postcode prefix and nothing more." * 3, "notes.txt")
    assert result["verdict"] == "Clean"


def test_linux_program_disguised_as_an_image_is_suspicious():
    result = mw.scan(b"\x7fELF" + bytes(200), "holiday.jpg")
    assert status(result, "disguised") == "suspicious"


# --- entropy ------------------------------------------------------------------------

@pytest.mark.parametrize("data", [b"", b"A" * 100, b"ABAB", bytes(range(256)) * 4, os.urandom(5000),
                                  b"The quick brown fox jumps over the lazy dog." * 20])
def test_entropy_matches_the_pure_python_formula(data):
    assert mw.entropy(data) == pytest.approx(shannon(data), abs=1e-9)


def test_entropy_of_one_repeated_byte_is_plain_zero():
    value = mw.entropy(b"\x00" * 4096)
    assert value == 0.0 and math.copysign(1, value) == 1


@pytest.mark.parametrize("name", ["data.bin", "backup.zip", "noextension", "photo.png"])
def test_high_entropy_alone_is_at_most_suspicious(name):
    result = mw.scan(os.urandom(64 * 1024), name)   # random bytes with no file-type header
    assert result["entropy"] > mw.ENTROPY_THRESHOLD
    assert result["verdict"] == "Suspicious"           # never "Malicious"
    assert status(result, "entropy") == "suspicious"


def zip_bytes() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("random.bin", os.urandom(64 * 1024))
    return buffer.getvalue()


def png_bytes() -> bytes:
    pixels = np.random.default_rng(9).integers(0, 256, (128, 128, 3), dtype=np.uint8)
    buffer = io.BytesIO()
    Image.fromarray(pixels).save(buffer, format="PNG")
    return buffer.getvalue()


@pytest.mark.parametrize("data, name, kind", [
    (zip_bytes(), "archive.zip", "ZIP archive"),
    (png_bytes(), "photo.png", "PNG image"),
    (b"\x00\x00\x00\x18ftypisom" + os.urandom(64 * 1024), "clip.mp4", "MP4"),
])
def test_high_entropy_in_compressed_formats_is_only_a_note(data, name, kind):
    result = mw.scan(data, name)
    assert result["entropy"] > mw.ENTROPY_THRESHOLD
    assert result["verdict"] == "Clean"
    assert status(result, "entropy") == "info"
    assert kind in result["detected_type"]
    assert [r["id"] for r in result["reasons"]] == ["entropy"]


def test_tiny_files_are_not_judged_by_entropy():
    result = mw.scan(os.urandom(500), "small.bin")
    assert status(result, "entropy") == "pass"


# --- result shape -------------------------------------------------------------------

def test_result_fields_and_reasons():
    result = mw.scan(b"hello", "hello.txt")
    assert set(result) == {"verdict", "summary", "reasons", "checks", "file_name", "apparent_name", "extension",
                           "detected_type", "size", "sha256", "md5", "entropy", "entropy_threshold"}
    assert result["size"] == 5 and result["entropy_threshold"] == 7.2
    assert result["sha256"] == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    assert result["md5"] == "5d41402abc4b2a76b9719d911017c592"


def test_reasons_are_the_checks_that_did_not_pass():
    result = mw.scan(fake_pe(), "invoice.pdf.exe")
    assert result["reasons"] == [c for c in result["checks"] if c["status"] != "pass"]
    assert {r["id"] for r in result["reasons"]} == {"extension", "double_extension"}


def test_empty_file_and_missing_name():
    result = mw.scan(b"", None)
    assert result["verdict"] == "Clean" and result["size"] == 0
    assert result["file_name"] == "file" and result["detected_type"] == "Empty file"


def test_control_characters_are_removed_from_the_name():
    result = mw.scan(b"x", "bad\x00name\r\n.txt")
    assert result["file_name"] == "badname.txt"
