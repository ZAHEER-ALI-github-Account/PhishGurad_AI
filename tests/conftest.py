"""
Shared pytest setup.

Runs before any test module imports the app, so the API tests use a fresh
in-memory database and fixed test secrets instead of the real ``.env``.
"""

import base64
import os

os.environ["PG_ENV"] = "test"
os.environ["PG_DB_URL"] = "sqlite:///:memory:"
os.environ["PG_CORS_ORIGINS"] = "http://localhost:5173"
os.environ["PG_SECRET_KEY"] = "test-only-jwt-secret-" + "x" * 43   # 64 characters
os.environ["PG_MASTER_KEY"] = base64.b64encode(bytes(range(32))).decode()
