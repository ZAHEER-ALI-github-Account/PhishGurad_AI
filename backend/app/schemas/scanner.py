"""Response models for the malware file scanner (Lab 09)."""

from typing import Literal

from pydantic import BaseModel, Field


class ScanCheck(BaseModel):
    """One scanner check and what it found."""

    id: str
    label: str
    status: Literal["pass", "info", "suspicious", "malicious"]
    detail: str


class FileScanResult(BaseModel):
    verdict: Literal["Clean", "Suspicious", "Malicious"]
    summary: str
    reasons: list[ScanCheck] = Field(description="The checks that did not pass (warnings and notes).")
    checks: list[ScanCheck] = Field(description="Every check that ran, in order.")
    file_name: str = Field(description="The uploaded name, with invisible characters shown as [U+202E].")
    apparent_name: str | None = Field(description="How the name looks on screen when it hides a U+202E trick.")
    extension: str
    detected_type: str = Field(description="The real type, from the file's first bytes.")
    size: int
    sha256: str
    md5: str
    entropy: float = Field(ge=0, le=8, description="Shannon entropy in bits per byte.")
    entropy_threshold: float
