/**
 * POST /api/blob/upload — issues one-time tokens so the browser can upload a
 * file over 4 MB straight to the PRIVATE Vercel Blob store (client upload).
 * Vercel Functions only accept 4.5 MB request bodies; files up to 4 MB are
 * still sent directly to the Python API.
 *
 * The Python route that receives the blob's pathname reads it into memory and
 * deletes it at once (backend/app/security/uploads.py). `ttlDays: 1` removes
 * any upload that is never processed (e.g. the tab was closed mid-upload).
 *
 * Needs BLOB_READ_WRITE_TOKEN (set by the Blob store connection).
 */
import { handleUpload } from "@vercel/blob/client";

/** uploads/<uuid> — the browser picks a random name; Blob adds a random suffix. */
const PATHNAME = /^uploads\/[0-9a-f-]{36}$/;

/** The scanner's 20 MB limit (PG_SCANNER_MAX_UPLOAD_MB) is the largest any route accepts. */
const MAX_BYTES = 20 * 1024 * 1024;

/** Only pages of this site may ask for tokens. */
function sameOrigin(request) {
  const origin = request.headers.get("origin");
  return origin !== null && new URL(origin).host === request.headers.get("host");
}

export async function POST(request) {
  if (!sameOrigin(request)) {
    return Response.json({ detail: "Uploads are only accepted from this site." }, { status: 403 });
  }
  let body;
  try {
    body = await request.json();
  } catch {
    return Response.json({ detail: "Invalid request." }, { status: 400 });
  }
  try {
    const result = await handleUpload({
      body,
      request,
      onBeforeGenerateToken: async (pathname) => {
        if (!PATHNAME.test(pathname)) throw new Error("Invalid upload name.");
        return {
          maximumSizeInBytes: MAX_BYTES,
          addRandomSuffix: true,
          allowOverwrite: false,
          validUntil: Date.now() + 10 * 60 * 1000,
          ttlDays: 1,
        };
      },
    });
    return Response.json(result);
  } catch (error) {
    // 400 tells Vercel Blob not to retry.
    return Response.json({ detail: error instanceof Error ? error.message : "Upload refused." }, { status: 400 });
  }
}
