/**
 * PhishGuard AI API client. Every call to the backend goes through here.
 *
 * In development Vite proxies /api to the FastAPI server (see vite.config.js),
 * so the default empty base URL works. Set VITE_API_URL to use another server.
 *
 * Secrets (passwords, keys, private keys) are only ever sent in request
 * bodies — never in URLs — and nothing here stores them in the browser.
 */
const BASE_URL = import.meta.env.VITE_API_URL ?? "";
const DEFAULT_TIMEOUT_MS = 15000;
const SLOW_TIMEOUT_MS = 120000;

/** Largest file the crypto tools accept (matches PG_MAX_UPLOAD_MB on the server). */
export const MAX_UPLOAD_MB = 10;
export const MAX_UPLOAD_BYTES = MAX_UPLOAD_MB * 1024 * 1024;

/**
 * On Vercel, files over 4 MB pass through private Vercel Blob storage (see fileFields below).
 * The upload notes in the tools say so; locally every file is sent straight to the API.
 */
export const LARGE_FILES_VIA_STORAGE = __BLOB_UPLOADS__;
export const LARGE_FILES_NOTE = "files over 4 MB pass briefly through private temporary storage and are deleted right after processing";

/** Largest file the malware scanner accepts (matches PG_SCANNER_MAX_UPLOAD_MB). */
export const SCANNER_MAX_UPLOAD_MB = 20;

/** Largest text the API accepts (rule R6). */
export const MAX_TEXT = 10000;

// The signed-in user's token. Kept here (in memory) so every request can send it;
// AuthContext decides where the session lives between page loads.
let authToken = null;
let onUnauthorized = null;

/** Set (or clear with null) the bearer token sent with every request. */
export function setAuthToken(token) {
  authToken = token;
}

/** Called when the server answers 401 to a request that carried a token (expired / revoked session). */
export function setUnauthorizedHandler(handler) {
  onUnauthorized = handler;
}

/** Error with a short, user-friendly message and the HTTP status (0 = no response). */
export class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

/** Turn the server's `detail` (a string, or a list of field errors for 422) into one message. */
function describeError(data, status) {
  const detail = data?.detail;
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail) && detail.length > 0) {
    return detail
      .map((error) => {
        const field = (error.loc ?? []).filter((part) => part !== "body").join(" › ");
        return field ? `${field}: ${error.msg}` : error.msg;
      })
      .join(" · ");
  }
  if (data === null && status >= 500) {
    // No JSON body: the dev proxy could not reach the backend, or it crashed.
    return "The API is not responding. Is the backend running?";
  }
  if (status === 403) {
    // The API always explains its own 403s in `detail`, so this one came from something in between.
    return "Blocked before it reached PhishGuard AI (403): security software or a proxy on this computer refused the request.";
  }
  return `Request failed (${status}).`;
}

/**
 * Send a request and return the raw Response (already checked for errors).
 * `body` is sent as JSON; `form` (FormData) is sent as multipart for file uploads.
 * An abort from the caller's `signal` is re-thrown unchanged (name "AbortError").
 */
async function send(path, { method = "GET", body, form, signal, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
  const signals = [AbortSignal.timeout(timeoutMs)];
  if (signal) signals.push(signal);

  // The browser sets the Content-Type itself for FormData (with its boundary) and URLSearchParams.
  const headers = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const sentToken = authToken;
  if (sentToken) headers.Authorization = `Bearer ${sentToken}`;

  let response;
  try {
    response = await fetch(`${BASE_URL}${path}`, {
      method,
      headers,
      body: form ?? (body === undefined ? undefined : JSON.stringify(body)),
      signal: AbortSignal.any(signals),
    });
  } catch (err) {
    if (err.name === "AbortError") throw err;
    const message =
      err.name === "TimeoutError"
        ? "The API took too long to respond."
        : "Cannot reach the PhishGuard AI API. Is the backend running?";
    throw new ApiError(message, 0);
  }

  if (!response.ok) {
    const data = await response.json().catch(() => null);
    if (response.status === 401 && sentToken && onUnauthorized) onUnauthorized();
    throw new ApiError(describeError(data, response.status), response.status);
  }
  return response;
}

/** Send a request and return the parsed JSON body. */
async function request(path, options) {
  const response = await send(path, options);
  return response.json();
}

const post = (path, body, options) => request(path, { method: "POST", body, ...options });

/** Build multipart form data, skipping empty values. */
function formData(fields) {
  const form = new FormData();
  for (const [name, value] of Object.entries(fields)) {
    if (value !== undefined && value !== null) form.append(name, value);
  }
  return form;
}

/** Read the file name from a Content-Disposition header (prefers the UTF-8 filename*). */
function fileNameFrom(disposition) {
  if (!disposition) return null;
  const utf8 = /filename\*=UTF-8''([^;]+)/i.exec(disposition);
  if (utf8) {
    try {
      return decodeURIComponent(utf8[1]);
    } catch {
      /* fall through to the plain filename */
    }
  }
  const plain = /filename="([^"]+)"/i.exec(disposition);
  return plain ? plain[1] : null;
}

/** POST a form and return the downloaded file as { blob, filename }. */
async function download(path, form, fallbackName) {
  const response = await send(path, { method: "POST", form, timeoutMs: SLOW_TIMEOUT_MS });
  const blob = await response.blob();
  return { blob, filename: fileNameFrom(response.headers.get("Content-Disposition")) ?? fallbackName };
}

/**
 * Files up to this size are sent straight to the API. On Vercel (`__BLOB_UPLOADS__`,
 * see vite.config.js) bigger files go to private Vercel Blob storage first, because
 * Vercel Functions accept at most 4.5 MB per request; the API reads the blob into
 * memory and deletes it at once (backend/app/security/uploads.py).
 */
const DIRECT_UPLOAD_BYTES = 4 * 1024 * 1024;

/** The form fields that carry a file: `{ file }`, or `{ blob_pathname, filename }` after a Blob upload. */
async function fileFields(file) {
  if (!__BLOB_UPLOADS__ || file.size <= DIRECT_UPLOAD_BYTES) return { file };
  const { uploadPresigned } = await import("@vercel/blob/client");
  try {
    const blob = await uploadPresigned(`uploads/${crypto.randomUUID()}`, file, {
      access: "private",
      handleUploadUrl: "/api/blob/upload",
      contentType: file.type || "application/octet-stream",
      multipart: file.size > 8 * 1024 * 1024,
    });
    return { blob_pathname: blob.pathname, filename: file.name };
  } catch {
    throw new ApiError("Could not upload the file. Check your connection and try again.", 0);
  }
}

/** Reject files over the upload limit before sending them. */
function checkFileSize(file, maxMb = MAX_UPLOAD_MB) {
  if (file.size > maxMb * 1024 * 1024) {
    throw new ApiError(`File too large — the limit is ${maxMb} MB.`, 413);
  }
}

// --- System ------------------------------------------------------------------

/** GET /api/health → { status, api, database, version } */
export const getHealth = (options) => request("/api/health", { timeoutMs: 5000, ...options });

/** GET /api/labs → the 13 labs */
export const getLabs = (options) => request("/api/labs", options);

/** GET /api/labs/{number} → one lab */
export const getLab = (number, options) => request(`/api/labs/${number}`, options);

// --- Cryptography Center -------------------------------------------------------

const C = "/api/crypto";

export const cryptoApi = {
  ciphers: (options) => request(`${C}/ciphers`, options),
  compare: (options) => request(`${C}/compare`, { timeoutMs: SLOW_TIMEOUT_MS, ...options }),

  // Classical ciphers: body = { text, ...key params, include_steps }
  classical: (cipher, mode, body) => post(`${C}/classical/${cipher}/${mode}`, body),
  caesarBruteforce: (text) => post(`${C}/classical/caesar/bruteforce`, { text }),
  caesarCrack: (text) => post(`${C}/classical/caesar/crack`, { text }),
  playfairSquare: (key) => post(`${C}/playfair/square`, { key }),
  frequency: (text) => post(`${C}/analysis/frequency`, { text }),

  // Encoding
  encode: (fmt, text) => post(`${C}/encode/${fmt}`, { text }),
  decode: (fmt, data) => post(`${C}/decode/${fmt}`, { data }),

  // Hashing and HMAC
  hash: (text, algorithm) => post(`${C}/hash`, { text, algorithm }),
  hashFile: async (file, algorithm) => {
    checkFileSize(file);
    return request(`${C}/hash/file`, {
      method: "POST", form: formData({ ...(await fileFields(file)), algorithm }), timeoutMs: SLOW_TIMEOUT_MS,
    });
  },
  avalanche: (a, b) => post(`${C}/hash/avalanche`, { a, b }),
  hmacCreate: (message, key) => post(`${C}/hmac/create`, { message, key }),
  hmacVerify: (message, key, mac) => post(`${C}/hmac/verify`, { message, key, mac }),

  // AES-256-GCM: body = { text | token, password } or { text | token, key }
  aesKey: () => post(`${C}/aes/key`),
  aesEncrypt: (body) => post(`${C}/aes/encrypt`, body, { timeoutMs: SLOW_TIMEOUT_MS }),
  aesDecrypt: (body) => post(`${C}/aes/decrypt`, body, { timeoutMs: SLOW_TIMEOUT_MS }),
  aesEncryptFile: async (file, password) => {
    checkFileSize(file);
    return download(`${C}/aes/encrypt-file`, formData({ ...(await fileFields(file)), password }), `${file.name}.pgenc`);
  },
  aesDecryptFile: async (file, password) => {
    checkFileSize(file);
    return download(`${C}/aes/decrypt-file`, formData({ ...(await fileFields(file)), password }), `decrypted-${file.name}`);
  },
  ecbDemo: (text, repeats) => post(`${C}/aes/ecb-demo`, { text, repeats }),

  // RSA, textbook RSA and hybrid
  rsaKeygen: (bits, password) =>
    post(`${C}/rsa/keygen`, { bits, password: password || undefined }, { timeoutMs: SLOW_TIMEOUT_MS }),
  rsaEncrypt: (text, publicPem) => post(`${C}/rsa/encrypt`, { text, public_pem: publicPem }),
  rsaDecrypt: (token, privatePem, password) =>
    post(`${C}/rsa/decrypt`, { token, private_pem: privatePem, password: password || undefined }),
  rsaTextbook: (p, q, e, m) => post(`${C}/rsa/textbook`, { p, q, e, m }),
  hybridEncrypt: (text, publicPem) => post(`${C}/hybrid/encrypt`, { text, public_pem: publicPem }),
  hybridDecrypt: (pkg, privatePem, password) =>
    post(`${C}/hybrid/decrypt`, { package: pkg, private_pem: privatePem, password: password || undefined }),

  // Digital signatures
  signKeygen: (algorithm, password) =>
    post(`${C}/sign/keygen`, { algorithm, password: password || undefined }, { timeoutMs: SLOW_TIMEOUT_MS }),
  sign: (message, privatePem, password) =>
    post(`${C}/sign`, { message, private_pem: privatePem, password: password || undefined }),
  verify: (message, signature, publicPem) =>
    post(`${C}/verify`, { message, signature, public_pem: publicPem }),
};

// --- Overview dashboard (Lab 01) -------------------------------------------------

export const dashboardApi = {
  overview: (options) => request("/api/dashboard/overview", options),
  ciaCheck: () => post("/api/dashboard/cia-check"),
};

// --- Threats & vulnerabilities (Lab 02) --------------------------------------------

export const threatsApi = {
  list: (options) => request("/api/threats", options),
  questions: (options) => request("/api/threats/checklist", options),
  score: (answers) => post("/api/threats/checklist", { answers }),
};

// --- Steganography (Lab 12) ------------------------------------------------------

export const stegoApi = {
  capacity: async (file) => {
    checkFileSize(file);
    return request("/api/stego/capacity", {
      method: "POST", form: formData(await fileFields(file)), timeoutMs: SLOW_TIMEOUT_MS,
    });
  },
  hide: async (file, message, password) => {
    checkFileSize(file);
    return request("/api/stego/hide", {
      method: "POST", form: formData({ ...(await fileFields(file)), message, password: password || undefined }),
      timeoutMs: SLOW_TIMEOUT_MS,
    });
  },
  reveal: async (file, password) => {
    checkFileSize(file);
    return request("/api/stego/reveal", {
      method: "POST", form: formData({ ...(await fileFields(file)), password: password || undefined }),
      timeoutMs: SLOW_TIMEOUT_MS,
    });
  },
};

// --- Threat scanner (Lab 09) ---------------------------------------------------------

export const scannerApi = {
  /** POST /api/scanner/file → { verdict, summary, reasons[], checks[], sha256, md5, entropy, … } */
  scanFile: async (file) => {
    checkFileSize(file, SCANNER_MAX_UPLOAD_MB);
    return request("/api/scanner/file", {
      method: "POST", form: formData(await fileFields(file)), timeoutMs: SLOW_TIMEOUT_MS,
    });
  },
};

// --- Accounts (Lab 03) ---------------------------------------------------------

export const authApi = {
  register: (username, password) => post("/api/auth/register", { username, password }),
  // OAuth2 password flow: form fields, not JSON.
  login: (username, password) =>
    request("/api/auth/login", { method: "POST", form: new URLSearchParams({ username, password }) }),
  me: (options) => request("/api/auth/me", options),
};

// --- Password security lab (Lab 03) ---------------------------------------------

export const passwordApi = {
  analyze: (password) => post("/api/password/analyze", { password }),
  hashDemo: (password) => post("/api/password/hash-demo", { password }, { timeoutMs: SLOW_TIMEOUT_MS }),
  generate: (options) => post("/api/password/generate", options),
};

// --- Key vault (sign-in required) ------------------------------------------------

export const vaultApi = {
  list: () => request(`${C}/keys`),
  save: ({ name, publicPem, privatePem, pemPassword }) =>
    post(`${C}/keys`, {
      name,
      public_pem: publicPem,
      private_pem: privatePem || undefined,
      pem_password: pemPassword || undefined,
    }),
  exportPrivate: (id, accountPassword) => post(`${C}/keys/${id}/export`, { account_password: accountPassword }),
  remove: (id) => send(`${C}/keys/${id}`, { method: "DELETE" }),
};
