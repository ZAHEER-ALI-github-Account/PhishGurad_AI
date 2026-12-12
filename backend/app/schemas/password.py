"""Request / response models for the password-security lab (Lab 03)."""

from typing import Annotated, Literal

from pydantic import BaseModel, Field, SecretStr

LabPassword = Annotated[SecretStr, Field(min_length=1, max_length=128)]


class PasswordRequest(BaseModel):
    password: LabPassword


class PasswordAnalysis(BaseModel):
    length: int
    classes: dict[str, bool]
    pool_size: int
    entropy_bits: float
    effective_bits: float
    common: bool
    patterns: list[str]
    score: int = Field(ge=0, le=4)
    label: str
    crack_time_seconds: float
    crack_time: str
    guesses_per_second: int
    suggestions: list[str]


class HashDemoRow(BaseModel):
    algorithm: str
    name: str
    hash: str
    second_hash: str
    same_both_times: bool
    salted: bool
    slow_by_design: bool
    ms: float
    note: str


class HashDemoResponse(BaseModel):
    rows: list[HashDemoRow]
    bcrypt_truncated: bool


class GenerateRequest(BaseModel):
    mode: Literal["password", "passphrase"] = "password"
    length: Annotated[int, Field(ge=8, le=128)] = 16
    lowercase: bool = True
    uppercase: bool = True
    digits: bool = True
    symbols: bool = True
    words: Annotated[int, Field(ge=4, le=12)] = 7
    separator: Literal["-", " ", ".", "_", ""] = "-"


class GenerateResponse(BaseModel):
    password: str
    entropy_bits: float
    mode: str
    detail: str
