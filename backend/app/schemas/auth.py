"""Request / response models for accounts and sign-in (Lab 03)."""

from datetime import datetime
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, SecretStr

Username = Annotated[str, Field(min_length=3, max_length=32, pattern=r"^[A-Za-z0-9_.-]+$",
                                description="3–32 letters, digits, '_', '.' or '-'. Not case-sensitive.")]


class RegisterRequest(BaseModel):
    username: Username
    password: Annotated[SecretStr, Field(min_length=1, max_length=128,
                                         description="At least 10 characters and not a common password.")]


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    created_at: datetime


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int = Field(description="Seconds until the token expires.")
    username: str
