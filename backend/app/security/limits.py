"""
Request-size limits (rule R6) and keeping uploaded files off the disk (rule R5).

Three layers protect file uploads:

1. ``BodySizeLimitMiddleware`` refuses any request body larger than the
   upload limit plus a little room for the form fields — straight away from
   the Content-Length header, or while the body streams in when no length is
   sent. Oversized uploads are never read in full.
2. ``keep_uploads_in_memory`` stops Starlette from writing uploads bigger than
   1 MB to a temporary file, so a file's contents (possibly secret plaintext)
   never touch the server's disk.
3. ``read_upload`` reads one uploaded file and enforces the exact limit.
"""

from fastapi import HTTPException, UploadFile
from starlette.formparsers import MultiPartParser
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

#: Room for the multipart boundaries, part headers and small form fields (e.g. a password).
MULTIPART_OVERHEAD = 64 * 1024


def too_large_message(max_bytes: int) -> str:
    """The friendly 413 message, e.g. "File too large — the limit is 10 MB."."""
    return f"File too large — the limit is {max_bytes // (1024 * 1024)} MB."


def keep_uploads_in_memory(max_bytes: int) -> None:
    """Keep every accepted upload in memory instead of a temporary file on disk.

    Starlette buffers each uploaded file in a SpooledTemporaryFile that moves to
    disk once it passes ``spool_max_size`` (1 MB by default). Raising that
    threshold above the upload limit keeps accepted uploads in memory; the
    middleware below makes sure nothing bigger is ever read.
    """
    MultiPartParser.spool_max_size = max_bytes + MULTIPART_OVERHEAD


def read_upload(upload: UploadFile, max_bytes: int) -> bytes:
    """Read an uploaded file into memory, refusing files larger than ``max_bytes``.

    Raises:
        HTTPException: 413 if the file is too large.
    """
    data = upload.file.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise HTTPException(status_code=413, detail=too_large_message(max_bytes))
    return data


def _content_length(scope: Scope) -> int | None:
    for name, value in scope.get("headers", []):
        if name == b"content-length":
            try:
                return int(value)
            except ValueError:
                return None
    return None


class BodySizeLimitMiddleware:
    """ASGI middleware that answers 413 for request bodies that are too large.

    ``default_upload_bytes`` is the file limit for every route; ``route_upload_bytes``
    gives specific paths a different limit (e.g. the malware scanner). The body may
    exceed the file limit by MULTIPART_OVERHEAD for form boundaries and fields.
    """

    def __init__(self, app: ASGIApp, default_upload_bytes: int,
                 route_upload_bytes: dict[str, int] | None = None) -> None:
        self.app = app
        self.default_upload_bytes = default_upload_bytes
        self.route_upload_bytes = route_upload_bytes or {}

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        upload_limit = self.route_upload_bytes.get(scope.get("path", ""), self.default_upload_bytes)
        max_body = upload_limit + MULTIPART_OVERHEAD
        message_text = too_large_message(upload_limit)

        # Fast path: the client announced the size up front.
        length = _content_length(scope)
        if length is not None and length > max_body:
            await JSONResponse({"detail": message_text}, status_code=413)(scope, receive, send)
            return

        # Slow path (no Content-Length, e.g. chunked uploads): count bytes as they arrive.
        received = 0

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > max_body:
                    # FastAPI passes HTTPExceptions raised while reading the body straight
                    # through, so the client gets this 413 instead of a parsing error.
                    raise HTTPException(status_code=413, detail=message_text)
            return message

        await self.app(scope, limited_receive, send)
