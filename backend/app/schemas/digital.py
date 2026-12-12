"""Request / response models for the threat library, vulnerability checklist (Lab 02) and steganography (Lab 12)."""

from typing import Annotated

from pydantic import BaseModel, Field, StrictBool


class Threat(BaseModel):
    id: str
    name: str
    category: str
    description: str
    example: str
    prevention: list[str]
    related_lab: int


class ChecklistQuestion(BaseModel):
    id: str
    question: str
    weight: int
    lab: int


class ChecklistRequest(BaseModel):
    """Every question id → true (yes, the secure answer) or false (no)."""

    answers: Annotated[dict[str, StrictBool], Field(max_length=50)]


class Vulnerability(BaseModel):
    id: str
    question: str
    advice: str
    weight: int
    lab: int


class ChecklistResult(BaseModel):
    score: int = Field(ge=0, le=100)
    risk_level: str
    secure_count: int
    total: int
    vulnerabilities: list[Vulnerability]
    summary: str


class StegoInfo(BaseModel):
    width: int
    height: int
    pixels: int
    has_alpha: bool
    capacity_bytes: int


class StegoHideResult(BaseModel):
    filename: str
    image_png_base64: str
    diff_png_base64: str = Field(description="Amplified difference: white where a colour value changed.")
    capacity_bytes: int
    payload_bytes: int
    bits_changed: int
    encrypted: bool


class StegoRevealResult(BaseModel):
    message: str
    encrypted: bool
    payload_bytes: int
