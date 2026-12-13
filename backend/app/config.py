"""
Application settings.

Values are read from environment variables with the ``PG_`` prefix, or from
``backend/.env`` (copy ``.env.example`` to create it). Real environment
variables win over the .env file, which is how the tests override them.

Secrets are never hard-coded: ``PG_SECRET_KEY`` (signs login tokens) and
``PG_MASTER_KEY`` (encrypts the key vault) come from the environment, and
:func:`check_settings` stops the app from starting when they are unsafe.
"""

import base64
import binascii
import os
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

#: The ``backend/`` folder, so .env is found no matter where the app is started from.
BACKEND_DIR = Path(__file__).resolve().parent.parent

#: The project's ``datasets/`` folder (common passwords, word lists, ...).
DATASETS_DIR = BACKEND_DIR.parent / "datasets"

APP_NAME = "PhishGuard AI"
APP_VERSION = "0.1.0"

#: Values copied from .env.example that must be replaced before use.
PLACEHOLDER_SECRETS = {"", "change-me", "change-me-base64-32-bytes"}
MIN_SECRET_LENGTH = 32

GENERATE_SECRET = 'python -c "import secrets; print(secrets.token_urlsafe(48))"'
GENERATE_MASTER_KEY = 'python -c "import base64, os; print(base64.b64encode(os.urandom(32)).decode())"'


def normalize_db_url(url: str) -> str:
    """Use the psycopg 3 driver for Postgres URLs (Neon and Vercel give ``postgres://...``)."""
    for prefix in ("postgres://", "postgresql://"):
        if url.startswith(prefix):
            return "postgresql+psycopg://" + url[len(prefix):]
    return url


def _split_csv(value: str) -> list[str]:
    """Turn ``"a, b,,c"`` into ``["a", "b", "c"]``."""
    return [item.strip() for item in value.split(",") if item.strip()]


class Settings(BaseSettings):
    """All runtime settings. Each field maps to an env var, e.g. ``db_url`` → ``PG_DB_URL``."""

    model_config = SettingsConfigDict(
        env_prefix="PG_",
        env_file=BACKEND_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    env: Literal["dev", "test", "prod"] = "dev"
    db_url: str = "sqlite:///./phishguard.db"
    # SecretStr hides the value in logs and reprs; read it with .get_secret_value().
    secret_key: SecretStr = SecretStr("change-me")
    master_key: SecretStr = SecretStr("change-me-base64-32-bytes")
    cors_origins: str = "http://localhost:5173"
    allowed_scan_hosts: str = "127.0.0.1,localhost"
    # Largest file the tools accept (encrypt / decrypt / hash a file, steganography).
    max_upload_mb: int = Field(default=10, ge=1, le=100)
    # The malware scanner alone accepts bigger files.
    scanner_max_upload_mb: int = Field(default=20, ge=1, le=100)

    @model_validator(mode="after")
    def _database_url(self) -> "Settings":
        """On Vercel the Neon integration sets DATABASE_URL; a real PG_DB_URL variable still wins."""
        if "PG_DB_URL" not in os.environ and os.environ.get("DATABASE_URL"):
            self.db_url = os.environ["DATABASE_URL"]
        self.db_url = normalize_db_url(self.db_url)
        return self

    @property
    def max_upload_bytes(self) -> int:
        """Upload limit in bytes for every route except the scanner."""
        return self.max_upload_mb * 1024 * 1024

    @property
    def scanner_max_upload_bytes(self) -> int:
        """Upload limit in bytes for /api/scanner/file."""
        return self.scanner_max_upload_mb * 1024 * 1024

    @property
    def master_key_bytes(self) -> bytes | None:
        """The key-vault master key as exactly 32 bytes, or None if PG_MASTER_KEY is missing or invalid."""
        value = self.master_key.get_secret_value().strip()
        try:
            raw = base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError):
            return None
        return raw if len(raw) == 32 else None

    @property
    def cors_origin_list(self) -> list[str]:
        """CORS origins as a list."""
        return _split_csv(self.cors_origins)

    @property
    def allowed_scan_host_list(self) -> list[str]:
        """Hosts the port checker may scan, as a list."""
        return _split_csv(self.allowed_scan_hosts)


def check_settings(config: Settings) -> list[str]:
    """Return the problems that must stop the app from starting (empty list = safe to start).

    * PG_SECRET_KEY signs every login token, so in EVERY environment it must be a
      real random value of at least 32 characters — never the .env.example placeholder.
    * In production the key vault must have a valid PG_MASTER_KEY (32 random bytes, Base64).
    """
    problems = []
    secret = config.secret_key.get_secret_value()
    if secret.strip() in PLACEHOLDER_SECRETS or len(secret) < MIN_SECRET_LENGTH:
        problems.append(
            "PG_SECRET_KEY in backend/.env must be a random value of at least "
            f"{MIN_SECRET_LENGTH} characters (it signs login tokens). Generate one with: {GENERATE_SECRET}"
        )
    if config.env == "prod" and config.master_key_bytes is None:
        problems.append(
            "PG_MASTER_KEY must be the Base64 of 32 random bytes in production (it encrypts the "
            f"key vault). Generate one with: {GENERATE_MASTER_KEY}"
        )
    return problems


settings = Settings()
