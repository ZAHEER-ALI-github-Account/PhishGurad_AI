"""
Vercel entry point: serves the FastAPI app (backend/app) as one Python Vercel Function.

vercel.json sends every /api/* request here (except /api/blob/*, which are Node functions).
The request keeps its original path, so the app's own /api/... routes match as usual.
"""

import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent / "backend"
sys.path.insert(0, str(BACKEND))

from app.main import app  # noqa: E402,F401  (Vercel looks for the name "app")
