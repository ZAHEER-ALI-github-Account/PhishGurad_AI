# PhishGuard AI

**Intelligent Cybersecurity Platform** — SMIU · BS Artificial Intelligence · Information Security Lab Project

PhishGuard AI turns the 13 SMIU Information Security labs into working features of one web app,
including a full Cryptography Center (encryption + decryption, step-by-step explanations and attacks).

> Work in progress — the project is built phase by phase. See [docs/BUILD.md](docs/BUILD.md) for the plan and the
> progress tracker.

## Labs → features

| Lab | Topic | Feature | Section |
|---|---|---|---|
| 01 | Introduction to Information Security | CIA Triad live check | Overview |
| 02 | Threats & Vulnerabilities | Threat library + vulnerability checklist | Digital Security |
| 03 | Password Security & Authentication | Strength analyzer, hashing demo, Argon2 login | Digital Security |
| 04 | Cryptography Basics | Reverse cipher, encoding, hashing, AES | Cryptography Center |
| 05 | Caesar Cipher | Encrypt/decrypt, brute force, frequency crack | Cryptography Center |
| 06 | Playfair Cipher | 5×5 key square + digraph rules | Cryptography Center |
| 07 | Network Security Basics | Hostname/IP, DNS, allow-listed port check | Network Security |
| 08 | Firewalls | Rule-based firewall simulator | Network Security |
| 09 | Antivirus & Malware | File hash, EICAR, entropy, extension checks | AI Threat Scanner |
| 10 | Email Security & Phishing | ML URL/email classifier | Email & URL Security |
| 11 | Digital Signatures | Ed25519 / RSA-PSS sign & verify, HMAC | Cryptography Center |
| 12 | Steganography | PNG LSB hide/reveal | Digital Security |
| 13 | Risk Assessment & Policies | Risk register, heat map, policies | Risk Assessment |

## Tech stack

- **Backend:** Python 3.12+, FastAPI, SQLAlchemy 2 + SQLite, Pydantic 2
- **Crypto:** `cryptography`, `argon2-cffi`, `bcrypt` (classical ciphers are hand-written for the labs)
- **Frontend:** React 18 + Vite, React Router, lucide-react, plain CSS (dark theme)
- **Tests:** pytest, httpx

## Setup (Windows PowerShell)

Requirements: Python 3.12+ and Node.js 20+.

**Terminal 1 — backend API**

```powershell
cd backend
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env      # then set the two secrets below
uvicorn app.main:app --reload
```

Before the first start, replace the placeholders in `backend\.env` (the app refuses to start while
`PG_SECRET_KEY` is a placeholder or shorter than 32 characters):

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"                    # → PG_SECRET_KEY (signs login tokens)
python -c "import base64, os; print(base64.b64encode(os.urandom(32)).decode())" # → PG_MASTER_KEY (encrypts the key vault)
```

`.env` is git-ignored — never commit it.

API: <http://127.0.0.1:8000> · interactive docs: <http://127.0.0.1:8000/docs>

**Terminal 2 — frontend**

```powershell
cd frontend
npm install
npm run dev
```

App: <http://localhost:5173>. The dev server forwards `/api` requests to the backend, and the top bar
shows a green **API online** dot when the backend is reachable.

## Tests

From the project root, with the backend venv activated:

```powershell
python -m pytest tests -v
```

## Project layout

```
backend/app/      FastAPI app: config, database, routes, labs catalog, crypto engine
backend/app/crypto/  pure-Python crypto engine (classical ciphers, analysis, modern crypto)
frontend/src/     React app: components, pages, services/api.js, styles/theme.css
tests/            pytest suites: crypto/, api/
docs/BUILD.md     phase-by-phase build plan, progress tracker and build log
```
