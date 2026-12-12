"""
Error handlers: short, friendly messages and never a stack trace (rule R7).

* ValueError (including the crypto engine's DecryptionError) → 400 with its
  message, e.g. {"detail": "Decryption failed: wrong key or data was modified"}.
* Invalid or oversized request data → 422 listing what is wrong. Unlike
  FastAPI's default, the submitted values are NOT echoed back, so a 10 001-
  character secret or a too-long password never appears in an error response.
"""

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import ValidationError


def register_error_handlers(app: FastAPI) -> None:
    """Attach the app-wide exception handlers."""

    @app.exception_handler(ValueError)
    async def value_error_handler(_: Request, exc: ValueError) -> JSONResponse:
        if isinstance(exc, ValidationError):
            # A Pydantic error's text includes the input values, so never show it.
            return JSONResponse({"detail": "Invalid input."}, status_code=422)
        return JSONResponse({"detail": str(exc)}, status_code=400)

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
        errors = [
            {"loc": list(error.get("loc", ())), "msg": error.get("msg", ""), "type": error.get("type", "")}
            for error in exc.errors()
        ]
        return JSONResponse({"detail": errors}, status_code=422)
