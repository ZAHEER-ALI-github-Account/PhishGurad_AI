"""
One way for every route to receive a file: sent directly, or through Vercel Blob.

Vercel Functions accept request bodies up to 4.5 MB. Bigger files go from the
browser straight to a PRIVATE Vercel Blob store (client upload, see
``api/blob/upload.js``); the route then receives only the blob's pathname.

``read_file`` hides the difference: it returns the file's bytes and name in
both cases. A blob is read into memory and deleted straight away (in a
``finally``), so it lives in storage only for the seconds the request takes.

Security:
- Only pathnames of the form ``uploads/<random id>`` are accepted, and they are
  looked up in this project's own store (the SDK resolves the store from its
  credentials) — a client can never make the server fetch an arbitrary URL.
- The size is checked with ``head`` before downloading, and again after.
- No long-lived Blob token: on Vercel the SDK uses the project's short-lived OIDC
  token, which arrives with each request (``x-vercel-oidc-token``); it is handed
  to the SDK for these Blob calls only.
"""

import logging
import re
from collections.abc import Callable, Iterator
from contextlib import nullcontext
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import StreamingResponse

from app.config import settings
from app.security.limits import read_upload, too_large_message

logger = logging.getLogger(__name__)

#: ``uploads/<uuid>`` plus the random suffix Vercel Blob adds. No dots or slashes.
BLOB_PATHNAME = re.compile(r"^uploads/[A-Za-z0-9-]{8,120}$")

#: Chunk size for streamed responses (Vercel's 4.5 MB response limit does not apply to streams).
STREAM_CHUNK = 1024 * 1024


@dataclass(frozen=True)
class ReceivedFile:
    data: bytes
    filename: str | None


def _blob_sdk():
    """The Vercel Blob sync SDK, imported lazily so local runs never need it."""
    try:
        from vercel.blob import sync as blob  # type: ignore[import-not-found]
    except ImportError as exc:  # pragma: no cover - only without the package installed
        raise HTTPException(status_code=503, detail="Large-file uploads are not available on this server.") from exc
    return blob


def _oidc_context(oidc_token: str | None):
    """Give the Blob SDK this request's OIDC token (it reads it from the Vercel headers context)."""
    if not oidc_token:
        return nullcontext()  # local runs: the SDK falls back to VERCEL_OIDC_TOKEN from .env.local
    try:
        from vercel.headers import HeadersContext  # type: ignore[import-not-found]
    except ImportError:  # pragma: no cover - installed with vercel-blob
        return nullcontext()
    return HeadersContext({"x-vercel-oidc-token": oidc_token}).use()


def read_blob(pathname: str, max_bytes: int, oidc_token: str | None = None) -> bytes:
    """Read a privately stored upload into memory, then delete it. Raises 400 / 413 / 503."""
    if not BLOB_PATHNAME.fullmatch(pathname):
        raise HTTPException(status_code=400, detail="Invalid upload reference.")
    with _oidc_context(oidc_token):
        return _read_and_delete(pathname, max_bytes)


def _read_and_delete(pathname: str, max_bytes: int) -> bytes:
    blob = _blob_sdk()
    try:
        try:
            info = blob.head_blob(pathname)
        except blob.BlobNotFoundError as exc:
            raise HTTPException(status_code=400, detail="The uploaded file has expired — please choose it again.") from exc
        if info.size > max_bytes:
            raise HTTPException(status_code=413, detail=too_large_message(max_bytes))
        data = blob.get_blob(pathname, access="private").body
        if len(data) > max_bytes:
            raise HTTPException(status_code=413, detail=too_large_message(max_bytes))
        return data
    except blob.BlobError as exc:
        logger.warning("Vercel Blob error while reading an upload: %s", type(exc).__name__)
        raise HTTPException(status_code=503, detail="Large-file storage is not available right now.") from exc
    finally:
        try:
            blob.delete_blob(pathname)
        except Exception:  # noqa: BLE001 - the daily clean-up job removes anything left behind
            logger.warning("Could not delete a temporary upload; the clean-up job will remove it.")


def file_input(max_bytes: Callable[[], int], description: str) -> Callable[..., ReceivedFile]:
    """A FastAPI dependency that returns the uploaded file, sent directly or via Blob."""

    def dependency(
        request: Request,
        file: Annotated[UploadFile | None, File(description=description)] = None,
        blob_pathname: Annotated[str | None, Form(max_length=140)] = None,
        filename: Annotated[str | None, Form(max_length=255)] = None,
    ) -> ReceivedFile:
        limit = max_bytes()
        if file is not None:
            return ReceivedFile(read_upload(file, limit), file.filename)
        if blob_pathname:
            return ReceivedFile(read_blob(blob_pathname, limit, request.headers.get("x-vercel-oidc-token")), filename)
        # Exactly the error FastAPI gave before when the required `file` field was missing.
        raise RequestValidationError([{"type": "missing", "loc": ("body", "file"), "msg": "Field required", "input": None}])

    return dependency


#: Files for the crypto and steganography tools (PG_MAX_UPLOAD_MB).
ToolFile = Annotated[ReceivedFile, Depends(file_input(lambda: settings.max_upload_bytes, "Up to 10 MB."))]

#: Files for the malware scanner (PG_SCANNER_MAX_UPLOAD_MB).
ScannerFile = Annotated[ReceivedFile, Depends(file_input(
    lambda: settings.scanner_max_upload_bytes,
    "Any file up to 20 MB. It is scanned in memory, never run or saved.",
))]


def _chunks(data: bytes) -> Iterator[bytes]:
    for start in range(0, len(data), STREAM_CHUNK):
        yield data[start:start + STREAM_CHUNK]


def stream_bytes(data: bytes, media_type: str, headers: dict[str, str] | None = None) -> StreamingResponse:
    """Send bytes as a streamed response, so results over 4.5 MB work on Vercel too."""
    return StreamingResponse(_chunks(data), media_type=media_type, headers=headers)
