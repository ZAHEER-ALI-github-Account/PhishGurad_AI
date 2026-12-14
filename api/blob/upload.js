/**
 * POST /api/blob/upload — lets the browser upload a file over 4 MB straight to the
 * PRIVATE Vercel Blob store (presigned client upload). Vercel Functions only accept
 * 4.5 MB request bodies; files up to 4 MB are still sent directly to the Python API.
 *
 * Token-free: the store is reached with the project's short-lived OIDC identity
 * (BLOB_STORE_ID + VERCEL_OIDC_TOKEN, provided by Vercel), so there is no long-lived
 * BLOB_READ_WRITE_TOKEN to leak. For each upload we issue a delegation that allows
 * one thing only: `put` to one random `uploads/<uuid>` pathname, at most 20 MB,
 * within 10 minutes.
 *
 * The Python route that receives the pathname reads the blob into memory and deletes
 * it at once (backend/app/security/uploads.py). `ttlDays: 1` removes any upload that
 * is never processed (e.g. the tab was closed mid-upload).
 */
import { issueSignedToken } from "@vercel/blob";
import { handleUploadPresigned } from "@vercel/blob/client";

/** uploads/<uuid> — the browser picks a random v4 UUID, so names cannot be guessed or reused. */
const PATHNAME = /^uploads\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** The scanner's 20 MB limit (PG_SCANNER_MAX_UPLOAD_MB) is the largest any route accepts. */
const MAX_BYTES = 20 * 1024 * 1024;

/** How long the browser has to start the upload. */
const VALID_MS = 10 * 60 * 1000;

/** Only pages of this site may ask for upload URLs. */
function sameOrigin(request) {
  const origin = request.headers.get("origin");
  if (!origin) return false;
  try {
    return new URL(origin).host === request.headers.get("host");
  } catch {
    return false;
  }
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
    const result = await handleUploadPresigned({
      body,
      request,
      getSignedToken: async (pathname) => {
        if (!PATHNAME.test(pathname)) throw new Error("Invalid upload name.");
        const validUntil = Date.now() + VALID_MS;
        const token = await issueSignedToken({
          pathname,
          operations: ["put"],
          validUntil,
          maximumSizeInBytes: MAX_BYTES,
        });
        return {
          token,
          urlOptions: { validUntil, maximumSizeInBytes: MAX_BYTES, allowOverwrite: false, ttlDays: 1 },
        };
      },
    });
    return Response.json(result);
  } catch (error) {
    // 400 tells Vercel Blob not to retry.
    return Response.json({ detail: error instanceof Error ? error.message : "Upload refused." }, { status: 400 });
  }
}
