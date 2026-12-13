# PhishGuard AI

**Intelligent Cybersecurity Platform** — SMIU · BS Artificial Intelligence · Information Security Lab Project

PhishGuard AI turns the 13 SMIU Information Security labs into working features of one web app: a live
security score, a malware file scanner, a full Cryptography Center (encrypt, decrypt, step-by-step
explanations and attacks) and digital-security tools for passwords, threats and steganography.
Every number on screen comes from the real crypto engine and the activity log — nothing is mocked.

![Overview — live security score](docs/screenshots/overview.png)

## Features

| Section | What it does | Labs | Status |
|---|---|---|---|
| **Overview** | Live security score out of 100, CIA Triad live check (AES-256-GCM, SHA-256, timed DB query), activity log, lab coverage | 01 | ✅ |
| **AI Threat Scanner** | File scanner: SHA-256/MD5 known-bad hash list, EICAR signature, risky and double extensions, right-to-left override, disguised programs, Shannon entropy. Files are scanned in memory and never stored | 09 | ✅ |
| **Cryptography Center** | 15 instruments: Caesar (brute force + frequency crack), Atbash, Affine, Vigenère, Playfair (5×5 key square), Reverse, Rail Fence, Columnar, Base64/Hex/Binary, Hashing & HMAC (avalanche effect), AES-256-GCM (text + files, ECB demo), RSA-OAEP (+ textbook RSA), Hybrid RSA+AES, Ed25519 / RSA-PSS signatures, encrypted Key Vault, and a cipher benchmark | 04, 05, 06, 11 | ✅ |
| **Digital Security** | Password strength analyzer, password-hashing demo (MD5 vs salted SHA-256 vs bcrypt vs Argon2id), passphrase generator, threat library + vulnerability checklist, PNG LSB steganography (hide / reveal) | 02, 03, 12 | ✅ |
| Email & URL Security | ML phishing classifier for URLs and e-mails | 10 | planned |
| Network Security | DNS / IP tools, allow-listed port check, firewall simulator | 07, 08 | planned |
| Risk Assessment | Risk register, heat map, policies | 13 | planned |
| Security Reports, Settings | PDF reports, account settings | — | planned |

Planned sections already have a designed page in the app that lists their labs.

## Screenshots

| Threat Scanner verdict | Cryptography Center | RSA instrument |
|---|---|---|
| ![Threat Scanner](docs/screenshots/scanner-result.png) | ![Cryptography Center](docs/screenshots/crypto.png) | ![RSA](docs/screenshots/rsa.png) |

## Tech stack

- **Backend:** Python 3.12+, FastAPI, SQLAlchemy 2, Pydantic 2, SQLite (local)
- **Security:** `cryptography` (AES-GCM, RSA, Ed25519), `argon2-cffi`, `bcrypt`, PyJWT; classical ciphers are hand-written for the labs
- **Analysis:** NumPy (entropy), Pillow (steganography)
- **Frontend:** React 18 + Vite, React Router 7, Recharts, lucide-react, plain CSS design system (self-hosted Geist and Clash Display fonts)
- **Tests:** pytest + httpx (800+ tests)

## Run locally (Windows PowerShell)

Requirements: Python 3.12+ and Node.js 20+.

The quickest way is `run.bat` in the project root: on the first run it creates the virtualenv, installs
everything and then opens the app. It needs `backend\.env` (see below).

Or run the two parts yourself:

**Terminal 1 — backend API**

```powershell
cd backend
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env      # then set the two secrets below
uvicorn app.main:app --reload
```

API: <http://127.0.0.1:8000> · interactive docs: <http://127.0.0.1:8000/docs>

**Terminal 2 — frontend**

```powershell
cd frontend
npm install
npm run dev
```

App: <http://localhost:5173>. The dev server forwards `/api` requests to the backend, and the top bar
shows a green **API online** dot when the backend is reachable.

## Environment variables

Set in `backend/.env` (copy `backend/.env.example`). `.env` is git-ignored — never commit it.

| Variable | Required | Description |
|---|---|---|
| `PG_SECRET_KEY` | yes | Signs login tokens (JWT, HS256). At least 32 random characters; the app refuses to start with the placeholder |
| `PG_MASTER_KEY` | in prod | Base64 of 32 random bytes; encrypts private keys saved in the Key Vault (the vault is disabled without it in dev) |
| `PG_ENV` | no | `dev` (default), `test` or `prod` |
| `PG_DB_URL` | no | SQLAlchemy database URL. Default `sqlite:///./phishguard.db` |
| `PG_CORS_ORIGINS` | no | Comma-separated frontend origins. Default `http://localhost:5173` |
| `PG_MAX_UPLOAD_MB` | no | Largest file for the crypto / steganography tools. Default `10` |
| `PG_SCANNER_MAX_UPLOAD_MB` | no | Largest file for the malware scanner. Default `20` |
| `PG_ALLOWED_SCAN_HOSTS` | no | Hosts the port checker may scan. Default `127.0.0.1,localhost` |

Generate the two secrets with:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"                    # → PG_SECRET_KEY
python -c "import base64, os; print(base64.b64encode(os.urandom(32)).decode())" # → PG_MASTER_KEY
```

## Tests

From the project root:

```powershell
pip install -r backend/requirements-dev.txt
python -m pytest
```

## Project layout

```
backend/app/          FastAPI app: config, database, routes, schemas, services, security
backend/app/crypto/   pure-Python crypto engine (classical ciphers, analysis, modern crypto)
backend/app/labs/     lab logic (CIA check, threats, passwords, malware, steganography)
datasets/             common passwords, wordlist, threat library, known-bad hashes
frontend/src/         React app: pages, components, styles, services/api.js
tests/                pytest suites: crypto/, api/, labs/
docs/                 build plan (BUILD.md), design contract, screenshots
```
