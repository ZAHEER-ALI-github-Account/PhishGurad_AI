# PhishGuard AI — BUILD.md (Phase-by-Phase)
### Intelligent Cybersecurity Platform · SMIU · BS Artificial Intelligence · Information Security Lab Project

This file is written **for an AI coding agent** (Claude Code, Cursor, Copilot, etc.) to build the
whole project **one phase at a time**, from an empty folder, until all 13 SMIU Information Security
labs are working features with a full **Cryptography Center** (encryption + decryption).

---

## 🤖 PART A — INSTRUCTIONS FOR THE AI (read first, every time)

### A1. How to work
1. Read this whole file once. Then look at the **Progress Tracker (A3)** and find the **first phase that is not `✅ DONE`**.
2. Build **only that phase**. Do not start code for later phases, even if it seems easy.
3. Follow the phase's **Tasks** in order, create exactly the **Files** listed, and write the **Tests** listed.
4. Run the phase's **Verify** commands. If anything fails, fix it and run again. Never mark a phase done with failing tests.
5. When every item in the phase's **Done checklist** is ticked:
   - change that phase's status in A3 to `✅ DONE` and fill in the date,
   - add a short entry to **Part D — Build Log** (what was built, test count, any notes),
   - print a short summary to the user and **STOP**. Wait for the user to say "next phase".
6. If a requirement is unclear, choose the simplest option that satisfies the spec, write the decision in the Build Log, and continue.
7. Never delete or rewrite work from earlier phases unless the current phase explicitly says so. Earlier tests must keep passing.

### A2. Golden rules (apply to every phase)
| # | Rule |
|---|---|
| R1 | Windows + PowerShell is the target OS. Give commands in PowerShell form. |
| R2 | `backend/app/crypto/` is **pure Python** — no FastAPI, no database imports. |
| R3 | Classical ciphers are hand-written (that's the lab). Modern crypto (AES, RSA, signatures, KDFs) **must** use the `cryptography` library — never hand-rolled. |
| R4 | Randomness for keys, salts, nonces, tokens comes only from `secrets` / `os.urandom`, never `random`. |
| R5 | Never store or log plaintext, passwords or private keys from cipher tools. Logs keep only cipher name, mode and input length. |
| R6 | Every input is validated with Pydantic. Limits: text ≤ 10 000 chars, files ≤ 20 MB, images ≤ 10 MP. |
| R7 | Errors to the client are short and friendly (`400 "Decryption failed: wrong key or data was modified"`). No stack traces. |
| R8 | Every insecure demo (MD5, SHA-1, ECB, textbook RSA, all classical ciphers) shows the label **"Educational — not secure"**. |
| R9 | `.env` is never committed. Only `.env.example`. |
| R10 | Every cipher must pass **decrypt(encrypt(x)) == x** tests. |
| R11 | Keep the code readable for a student: docstrings on every public function, comments explaining the maths. |

### A3. Progress tracker  ← the AI updates this table

| Phase | Name | Labs | Status | Date |
|---|---|---|---|---|
| 0 | Project scaffold | – | ✅ DONE | 2026-12-02 |
| 1 | Classical ciphers I: Reverse, Caesar, Playfair | 04, 05, 06 | ✅ DONE | 2026-12-02 |
| 2 | Classical ciphers II: Vigenère, Affine, Rail Fence, Columnar, Atbash, Encoding | 04 | ✅ DONE | 2026-12-02 |
| 3 | Hashing & integrity | 04, 09, 11 | ✅ DONE | 2026-12-02 |
| 4 | AES-256-GCM symmetric encryption | 04 | ✅ DONE | 2026-12-02 |
| 5 | RSA, Hybrid encryption & Digital Signatures | 11 | ✅ DONE | 2026-12-02 |
| 6 | Cryptography API routes | 04, 05, 06, 11 | ✅ DONE | 2026-12-02 |
| 7 | Cryptography Center UI | 04, 05, 06, 11 | ✅ DONE | 2026-12-02 |
| 8 | Auth, password security & key vault | 03 | ✅ DONE | 2026-12-02 |
| 9 | Overview dashboard + CIA Triad | 01 | ✅ DONE | 2026-12-02 |
| 10 | Threats library & Steganography | 02, 12 | ✅ DONE | 2026-12-03 |
| 11 | Malware file scanner | 09 | ✅ DONE | 2026-12-04 |
| 12 | ML phishing detector (URL + email) | 10 | ⬜ TODO | |
| 13 | Network security & Firewall simulator | 07, 08 | ⬜ TODO | |
| 14 | Risk assessment & policies | 13 | ⬜ TODO | |
| 15 | Security reports, settings & final polish | all | ⬜ TODO | |

Status values: `⬜ TODO` → `🟨 IN PROGRESS` → `✅ DONE`

### A4. Prompt the user pastes to start each phase
```
Read BUILD.md. Follow Part A exactly. Build the next phase that is not ✅ DONE.
Run its Verify commands, tick its Done checklist, update the Progress Tracker
and Build Log, then stop and give me a short summary.
```

---

## 📘 PART B — PROJECT REFERENCE (shared by all phases)

### B1. Lab → feature map
| Lab | Manual topic | Feature in PhishGuard AI | Phase |
|---|---|---|---|
| 01 | Intro to Information Security | CIA Triad live check (AES round-trip, SHA-256 tamper test, health) | 9 |
| 02 | Threats & Vulnerabilities | Threat library + vulnerability checklist score | 10 |
| 03 | Password Security & Authentication | Strength analyzer, hashing demo, generator, Argon2 login | 8 |
| 04 | Cryptography Basics | Reverse cipher, encoding ≠ encryption, hashing, AES, symmetric vs asymmetric | 1–4 |
| 05 | Caesar Cipher | Encrypt/decrypt, brute force, frequency-analysis crack | 1 |
| 06 | Playfair Cipher | Encrypt/decrypt with 5×5 key square + step explanation | 1 |
| 07 | Network Security Basics | Hostname/IP, DNS lookup, allow-listed port check | 13 |
| 08 | Firewalls | Rule-based firewall simulator | 13 |
| 09 | Antivirus & Malware | File hash, bad-hash match, EICAR, entropy, extension checks | 11 |
| 10 | Email Security & Phishing | ML URL/email classifier + explainable rules | 12 |
| 11 | Digital Signatures | Ed25519 / RSA-PSS sign & verify, tamper demo, HMAC | 3, 5 |
| 12 | Steganography | PNG LSB hide/reveal, encrypt-then-hide | 10 |
| 13 | Risk Assessment & Policies | L×I risk register, heat map, policy generator | 14 |

### B2. Tech stack
- **Backend:** Python 3.12+, FastAPI, Uvicorn, SQLAlchemy 2 + SQLite, Pydantic 2
- **Crypto:** `cryptography`, `argon2-cffi`, `bcrypt`
- **ML:** scikit-learn, pandas, joblib · **Images:** Pillow · **PDF:** reportlab
- **Frontend:** React 18 + Vite, React Router, Recharts, lucide-react, plain CSS (dark theme)
- **Tests:** pytest, pytest-cov, httpx

### B3. Final folder structure (built up across phases)
```
phishguard-ai/
├── backend/
│   ├── app/
│   │   ├── main.py  config.py  database.py
│   │   ├── crypto/                    pure Python crypto engine
│   │   │   ├── utils.py
│   │   │   ├── classical/   reverse.py caesar.py playfair.py vigenere.py affine.py
│   │   │   │                rail_fence.py columnar.py atbash.py
│   │   │   ├── modern/      encoding.py hashing.py aes.py rsa.py hybrid.py signatures.py
│   │   │   └── analysis/    frequency.py entropy.py
│   │   ├── labs/            lab01_cia.py … lab13_risk.py
│   │   ├── models/  schemas/  routes/  services/  security/  ml/
│   ├── requirements.txt  .env.example
├── frontend/src/  components/ pages/ pages/crypto/ services/api.js styles/theme.css
├── datasets/  models/  reports/
├── tests/  crypto/  labs/  api/
├── BUILD.md  README.md  .gitignore  pytest.ini
```

### B4. Common cipher contract (used from Phase 1 onwards)
Every cipher module in `crypto/classical/` exposes:
```python
def encrypt(text: str, **key) -> str
def decrypt(text: str, **key) -> str
def explain(text: str, mode: str, **key) -> list[dict]   # [{"title", "detail", "data"}]
```
Invalid keys raise `ValueError("clear human message")`.

Every cipher API response (Phase 6+) has this shape:
```json
{ "cipher": "caesar", "mode": "encrypt", "input": "HELLO", "output": "KHOOR",
  "key_info": {"shift": 3}, "steps": [ {"title": "...", "detail": "...", "data": null} ],
  "category": "classical-substitution",
  "security_note": "Only 25 keys — broken by brute force. Educational — not secure." }
```

### B5. Verified test vectors (must pass)
| Cipher | Input | Key | Expected |
|---|---|---|---|
| Reverse | `HELLO` | – | `OLLEH` |
| Caesar | `HELLO` | 3 | `KHOOR` |
| Playfair | `INSTRUMENTS` | `MONARCHY` | `GATLMZCLRQXA` |
| Playfair | `HIDETHEGOLDINTHETREESTUMP` | `PLAYFAIREXAMPLE` | `BMODZBXDNABEKUDMUIXMMOUVIF` |
| Vigenère | `ATTACKATDAWN` | `LEMON` | `LXFOPVEFRNHR` |
| Affine | `AFFINECIPHER` | a=5, b=8 | `IHHWVCSWFRCP` |
| Rail Fence | `WEAREDISCOVEREDFLEEATONCE` | 3 rails | `WECRLTEERDSOEEFEAOCAIVDEN` |
| Columnar | `WEAREDISCOVEREDFLEEATONCE` | `ZEBRAS`, X padding | `EVLNXACDTXESEAXROFOXDEECXWIREE` |
| Atbash | `HELLO` | – | `SVOOL` |
| SHA-256 | `Hello` | – | `185f8db32271fe25f561a6fc938b2e264306ec304eda518007d1764826381969` |
| MD5 | `Hello` | – | `8b1a9953c4611296a827abf8c47804d7` |
| Textbook RSA | m=65 | p=61, q=53, e=17 | n=3233, d=2753, c=2790 |

---

## 🛠 PART C — THE PHASES

> Each phase: **Goal → Files → Tasks → Tests → Verify → Done checklist**.

---

### PHASE 0 — Project scaffold
**Goal:** an empty but running full-stack app: FastAPI backend + React frontend talking to each other.

**Files**
```
backend/requirements.txt  backend/.env.example  backend/app/__init__.py
backend/app/main.py  backend/app/config.py  backend/app/database.py
backend/app/routes/system.py  backend/app/labs/catalog.py
backend/app/crypto/__init__.py (+ empty classical/, modern/, analysis/ packages)
frontend/ (Vite React app)  frontend/src/components/Sidebar.jsx  Topbar.jsx  Card.jsx
frontend/src/pages/*.jsx (placeholder page per section)  frontend/src/services/api.js
frontend/src/styles/theme.css  tests/api/test_system.py  pytest.ini  .gitignore  README.md
```

**Tasks**
1. `requirements.txt`:
   ```
   fastapi>=0.115
   uvicorn[standard]>=0.30
   sqlalchemy>=2.0
   pydantic>=2.7
   pydantic-settings>=2.3
   python-multipart>=0.0.9
   cryptography>=43
   argon2-cffi>=23.1
   bcrypt>=4.1
   pyjwt>=2.9
   scikit-learn>=1.5
   pandas>=2.2
   joblib>=1.4
   pillow>=10.4
   reportlab>=4.2
   tldextract>=5.1
   pytest>=8.3
   pytest-cov>=5.0
   httpx>=0.27
   ```
2. `.env.example`: `PG_ENV=dev`, `PG_DB_URL=sqlite:///./phishguard.db`, `PG_SECRET_KEY=change-me`, `PG_MASTER_KEY=change-me-base64-32-bytes`, `PG_CORS_ORIGINS=http://localhost:5173`, `PG_ALLOWED_SCAN_HOSTS=127.0.0.1,localhost`.
3. `config.py` reads settings with pydantic-settings; `database.py` creates engine, `SessionLocal`, `Base`, `get_db()`.
4. `main.py`: FastAPI app titled "PhishGuard AI", CORS from settings, includes `system` router, creates tables at startup.
5. `routes/system.py`: `GET /` → `{"message": "PhishGuard AI API running"}`, `GET /api/health` → API + DB status, `GET /api/labs` and `GET /api/labs/{n}` from `labs/catalog.py` (13 labs: number, title, objectives, feature, section, phase). `n` outside 1–13 → 404.
6. Frontend: Vite React app, React Router, dark theme (`--bg #0b1020`, `--card #121a2f`, `--accent #22d3ee`, `--ok #22c55e`, `--danger #ef4444`). Sidebar with 9 sections: Overview, AI Threat Scanner, Email & URL Security, Cryptography Center, Network Security, Digital Security, Risk Assessment, Security Reports, Settings. Topbar shows a green "API online" / red "Not connected" dot from `/api/health`.
7. `vite.config.js` proxies `/api` → `http://127.0.0.1:8000`.
8. `pytest.ini` sets `pythonpath = backend` and `testpaths = tests`.

**Tests** — `tests/api/test_system.py`: root returns message; health returns ok; labs returns 13 items; lab 5 title contains "Caesar"; lab 99 → 404.

**Verify**
```powershell
cd backend; python -m venv venv; .\venv\Scripts\Activate.ps1
pip install -r requirements.txt; Copy-Item .env.example .env
uvicorn app.main:app --reload            # terminal 1
cd ..\frontend; npm install; npm run dev  # terminal 2
cd ..; python -m pytest tests -v          # terminal 3
```

**Done checklist**
- [x] http://127.0.0.1:8000/docs opens
- [x] http://localhost:5173 shows sidebar + "API online"
- [x] All Phase 0 tests pass
- [x] Tracker + Build Log updated

---

### PHASE 1 — Classical ciphers I: Reverse, Caesar, Playfair (Labs 04, 05, 06) ★
**Goal:** correct, fully tested encryption **and** decryption for the three ciphers in the lab manual, with step-by-step explanations and Caesar attacks.

**Files**
```
backend/app/crypto/utils.py
backend/app/crypto/classical/reverse.py  caesar.py  playfair.py
backend/app/crypto/analysis/frequency.py
tests/crypto/test_reverse.py  test_caesar.py  test_playfair.py  test_frequency.py
```

**Tasks**
1. `utils.py`: `ALPHABET`, `shift_letter(ch, k)` (case preserved, non-letters unchanged), `letters_only(text)`, `gcd`, `mod_inverse(a, m)` via extended Euclid (raise `ValueError` if none).
2. **Reverse (Lab 04)**: `encrypt = decrypt = text[::-1]`; `explain` shows index mapping. Note: no key → no security (Kerckhoffs's principle).
3. **Caesar (Lab 05)**:
   - `E(x) = (x + k) mod 26`, `D(x) = (x − k) mod 26`, shift `1..25` else `ValueError`.
   - Case preserved; spaces/digits/punctuation unchanged.
   - `explain`: plain alphabet vs shifted alphabet + per-letter mapping.
   - `brute_force(text) -> list[{"shift", "text", "score"}]` for all 25 shifts, sorted best first.
   - `crack(text) -> {"shift", "plaintext", "confidence"}` using chi-squared score.
4. **frequency.py**: English letter frequencies table, `letter_counts(text)`, `chi_squared(text)` (lower = more English-like).
5. **Playfair (Lab 06)**:
   - `key_square(key) -> 5×5 list`: uppercase, J→I, drop non-letters and duplicates, then fill with `ABCDEFGHIKLMNOPQRSTUVWXYZ`. Empty key → `ValueError`.
   - `prepare(text) -> list[str]` digraphs: letters only, uppercase, J→I; if a pair has two equal letters insert `X` between them (use `Q` if the letter is `X`); pad odd length with `X`.
   - Encrypt rules: same row → right (wrap); same column → below (wrap); rectangle → own row, other letter's column.
   - Decrypt rules: same row → left; same column → above; rectangle same.
   - `decrypt` returns raw text; `clean_decrypted(text)` removes filler `X` between duplicate letters and trailing `X` (documented as "best guess").
   - `explain` lists for each digraph: the pair, positions, rule used (`row` / `column` / `rectangle`), result.

**Tests**
- Vectors from B5 for Reverse, Caesar, both Playfair vectors.
- Caesar: case and punctuation preserved (`"Hello, World!"` shift 3 → `"Khoor, Zruog!"`); shift 0 and 26 → `ValueError`; `crack` of a 1-sentence English Caesar text recovers the right shift.
- Playfair: key square for `MONARCHY` row 0 = `M O N A R`; `prepare("BALLOON")` → `BA LX LO ON`; decrypt of each vector gives the prepared plaintext.
- Round-trip: 50 random uppercase strings for Caesar (all shifts), and for Playfair `decrypt(encrypt(x)) == "".join(prepare(x))`.

**Verify** `python -m pytest tests/crypto -v`

**Done checklist**
- [x] All B5 vectors for these ciphers pass
- [x] Round-trip tests pass
- [x] `crypto/` has no FastAPI/DB imports
- [x] Tracker + Build Log updated

---

### PHASE 2 — Classical ciphers II + Encoding (Lab 04 extension)
**Goal:** more classical ciphers so the Crypto Center covers substitution, polyalphabetic and transposition families; encoding to teach "encoding ≠ encryption".

**Files**
```
backend/app/crypto/classical/vigenere.py  affine.py  rail_fence.py  columnar.py  atbash.py
backend/app/crypto/modern/encoding.py
tests/crypto/test_vigenere.py  test_affine.py  test_rail_fence.py  test_columnar.py
tests/crypto/test_atbash.py  test_encoding.py
```

**Tasks**
1. **Vigenère**: `C_i = (P_i + K_j) mod 26`; key letters only (else `ValueError`); key index advances only on letters; case preserved. `explain` = table of plain / key letter / shift / cipher. Bonus `estimate_key_length(text)` via index of coincidence.
2. **Affine**: `E(x) = (a·x + b) mod 26`, `D(y) = a⁻¹(y − b) mod 26`; `a` must be coprime with 26 — error message lists valid values `1,3,5,7,9,11,15,17,19,21,23,25`. `explain` shows the modular-inverse calculation.
3. **Rail Fence**: rails 2–10; decrypt rebuilds the zig-zag lengths first. `explain` returns the zig-zag grid.
4. **Columnar transposition**: key word → column order (alphabetical, ties left-to-right); pad with `X`; decrypt reverses.
5. **Atbash**: `A↔Z`; encrypt == decrypt.
6. **Encoding**: Base64, Hex, Binary encode/decode (UTF-8). Every response includes the note *"Encoding is NOT encryption — anyone can reverse it without a key."*

**Tests** — B5 vectors (Vigenère, Affine, Rail Fence, Atbash); invalid keys (Affine a=13, empty Vigenère key, 1 rail); 50-string round-trips each; encoding round-trip incl. Urdu/emoji text.

**Verify** `python -m pytest tests/crypto -v`

**Done checklist**
- [x] All vectors + round-trips pass, Phase 1 tests still pass
- [x] Tracker + Build Log updated

---

### PHASE 3 — Hashing & integrity (Labs 04, 09, 11)
**Goal:** hashing tools that prove integrity and support the malware scanner and signatures later.

**Files** `backend/app/crypto/modern/hashing.py`, `backend/app/crypto/analysis/entropy.py`, `tests/crypto/test_hashing.py`, `tests/crypto/test_entropy.py`

**Tasks**
1. `hash_text(text, algorithm)` for `md5, sha1, sha256, sha512, sha3_256, blake2b`; MD5/SHA-1 return `"broken": true` flag.
2. `hash_file(fileobj, algorithm)` streams 64 KB chunks.
3. `compare(h1, h2)` with `hmac.compare_digest`.
4. `avalanche(a, b)` → both SHA-256 hashes, number and % of differing bits.
5. `hmac_create(message, key)` / `hmac_verify(message, key, mac)` with HMAC-SHA256.
6. `entropy.shannon(data: bytes) -> float` (0–8 bits/byte).

**Tests** — SHA-256 and MD5 vectors from B5 (this is the Lab 11 manual code); file hash equals text hash for same bytes; avalanche("Hello","hello") differing bits between 30 % and 70 %; HMAC verify true for correct, false for modified message or wrong key; entropy of `b"AAAA"` = 0, of `os.urandom(4096)` > 7.5.

**Done checklist**
- [x] Tests pass, earlier tests pass
- [x] Tracker + Build Log updated

---

### PHASE 4 — AES-256-GCM symmetric encryption (Lab 04)
**Goal:** real-world authenticated encryption for text and files, with password-based keys.

**Files** `backend/app/crypto/modern/aes.py`, `tests/crypto/test_aes.py`

**Tasks**
1. `generate_key() -> str` (32 random bytes, Base64).
2. `derive_key(password, salt, kdf="scrypt")` — Scrypt n=2¹⁵, r=8, p=1; PBKDF2-HMAC-SHA256 600 000 iterations as option.
3. `encrypt_text(text, password=None, key=None) -> str` — exactly one of password/key. Fresh 12-byte nonce every call. Output Base64 of `version(1) ‖ salt(16) ‖ nonce(12) ‖ ciphertext+tag`.
4. `decrypt_text(token, password=None, key=None) -> str`; on `InvalidTag` raise `DecryptionError("Decryption failed: wrong key or data was modified")`.
5. `encrypt_file(bytes, password) -> bytes` / `decrypt_file(bytes, password) -> bytes` with header magic `PGAI` + version + salt + nonce.
6. `ecb_demo(text)` — AES-ECB on repeated 16-byte blocks to show identical ciphertext blocks; returns `insecure: true`. Used only for teaching.

**Tests** — round-trip with password and with key; same plaintext twice → different ciphertext; wrong password → `DecryptionError`; flip one byte → `DecryptionError`; file round-trip on 1 MB random bytes; bad magic header rejected; ECB demo shows repeated blocks.

**Done checklist**
- [x] Tests pass, earlier tests pass
- [x] No use of `random` module anywhere in `crypto/`
- [x] Tracker + Build Log updated

---

### PHASE 5 — RSA, Hybrid encryption & Digital Signatures (Lab 11)
**Goal:** asymmetric encryption and signatures, plus the hybrid scheme used by TLS/PGP.

**Files** `backend/app/crypto/modern/rsa.py`, `hybrid.py`, `signatures.py`, `tests/crypto/test_rsa.py`, `test_hybrid.py`, `test_signatures.py`

**Tasks**
1. **RSA**: `generate_keypair(bits=2048|3072)` → PEM strings (public SubjectPublicKeyInfo, private PKCS#8, optional password protection). `encrypt(text, public_pem)` / `decrypt(token, private_pem)` with **OAEP SHA-256 + MGF1-SHA256**, Base64 output. Plaintext > max size (190 bytes for 2048) → `ValueError` suggesting Hybrid.
2. **Textbook RSA** `textbook(p, q, e, m)` → n, φ, d, c, decrypted m, with steps; validates primes and gcd(e, φ)=1; marked insecure.
3. **Hybrid**: random AES-256 key → AES-GCM the message → wrap key with RSA-OAEP → return JSON package `{wrapped_key, nonce, ciphertext}` (Base64). Decrypt reverses.
4. **Signatures**: `generate_signing_keypair("ed25519"|"rsa-pss")`; `sign(message|bytes, private_pem)`; `verify(message, signature, public_pem) -> bool` (never raises for invalid signature). RSA-PSS uses SHA-256, MGF1, max salt length.

**Tests** — RSA round-trip both sizes; too-long text rejected; textbook vector from B5; hybrid round-trip on a 5 000-char text; wrong private key fails; signature valid → True, change one char → False, wrong public key → False, both algorithms.

**Done checklist**
- [x] Tests pass, earlier tests pass
- [x] Tracker + Build Log updated

---

### PHASE 6 — Cryptography API routes
**Goal:** expose the whole crypto engine through FastAPI with the uniform response shape (B4).

**Files**
```
backend/app/schemas/crypto.py  backend/app/routes/crypto.py
backend/app/models/activity.py  backend/app/services/activity.py
tests/api/test_crypto_routes.py
```

**Tasks**
1. `activity_logs` table: id, user_id (nullable), section, action, detail JSON, lab_number, created_at. `log_activity()` helper — stores cipher name, mode, input length only (R5).
2. Routes (prefix `/api/crypto`):
   | Method | Path |
   |---|---|
   | GET | `/ciphers` (list with category, key params, lab number, security level) |
   | POST | `/classical/{cipher}/encrypt` · `/classical/{cipher}/decrypt` (reverse, caesar, playfair, vigenere, affine, railfence, columnar, atbash) |
   | POST | `/classical/caesar/bruteforce` · `/classical/caesar/crack` · `/playfair/square` · `/analysis/frequency` |
   | POST | `/encode/{fmt}` · `/decode/{fmt}` |
   | POST | `/hash` · `/hash/file` · `/hash/avalanche` · `/hmac/create` · `/hmac/verify` |
   | POST | `/aes/key` · `/aes/encrypt` · `/aes/decrypt` · `/aes/encrypt-file` · `/aes/decrypt-file` · `/aes/ecb-demo` |
   | POST | `/rsa/keygen` · `/rsa/encrypt` · `/rsa/decrypt` · `/rsa/textbook` |
   | POST | `/hybrid/encrypt` · `/hybrid/decrypt` |
   | POST | `/sign/keygen` · `/sign` · `/verify` |
   | GET | `/compare` (table of all ciphers + live speed on 1 KB) |
3. `ValueError` / `DecryptionError` → HTTP 400 with `{"detail": message}`. Unknown cipher → 404. Oversized input → 422.
4. File endpoints return downloads (`application/octet-stream`, filename `*.pgenc` / original name).

**Tests** — one encrypt + decrypt round-trip per classical cipher through the API; Caesar crack; AES text round-trip + wrong password 400; RSA keygen + encrypt/decrypt; sign/verify valid and tampered; activity table contains no plaintext.

**Done checklist**
- [x] All endpoints visible and working in `/docs`
- [x] Tests pass, earlier tests pass
- [x] Tracker + Build Log updated

---

### PHASE 7 — Cryptography Center UI
**Goal:** a polished, teaching-friendly interface for every cipher.

**Files**
```
frontend/src/pages/crypto/CryptoHome.jsx  CipherPage.jsx  Caesar.jsx  Playfair.jsx
  Vigenere.jsx Affine.jsx RailFence.jsx Columnar.jsx Atbash.jsx Reverse.jsx Encoding.jsx
  Hashing.jsx AES.jsx RSA.jsx Hybrid.jsx Signatures.jsx Compare.jsx
frontend/src/components/ModeToggle.jsx ResultPanel.jsx CipherStepper.jsx KeySquare.jsx
  AlphabetWheel.jsx RailGrid.jsx CopyButton.jsx SecurityNote.jsx
frontend/src/services/api.js (add crypto functions)
```

**Tasks**
1. **CryptoHome**: card grid grouped *Classical substitution · Transposition · Encoding · Hashing · Symmetric · Asymmetric · Signatures*; each card shows lab badge and "Educational" or "Secure" tag.
2. **Shared cipher layout** (`CipherPage`): Encrypt/Decrypt toggle → input + key controls → Run → output with Copy and **"Send to decrypt"** (moves output to input and flips mode) → collapsible steps → visual widget → security note.
3. Widgets: Caesar alphabet rows + **Attack tab** (brute-force table, auto-crack); Playfair 5×5 square highlighting each digraph and rule; Rail Fence zig-zag grid; Affine modular-inverse working; Vigenère shift table.
4. AES page: password or generated key, text and file tabs, file download, red error on wrong password, ECB vs GCM demo.
5. RSA / Hybrid pages: key generation, PEM boxes with download buttons, encrypt/decrypt.
6. Signatures page: keygen, sign, verify with large green **VALID** / red **INVALID** badge and a **"Tamper"** button.
7. Hashing page: algorithm selector, file hash, avalanche visual, HMAC.
8. Compare page: table + bar chart (Recharts) of speed and key space.

**Verify** — manual: for each cipher encrypt sample text → "Send to decrypt" → original text appears. `npm run build` succeeds with no errors.

**Done checklist**
- [x] Every cipher round-trips in the browser
- [x] Playfair `MONARCHY` / `INSTRUMENTS` shows `GATLMZCLRQXA` with square highlighted
- [x] `npm run build` passes
- [x] Tracker + Build Log updated

---

### PHASE 8 — Auth, password security & key vault (Lab 03)
**Goal:** secure login and the full password-security lab.

**Files**
```
backend/app/models/user.py  key.py  backend/app/security/passwords.py tokens.py deps.py
backend/app/routes/auth.py  password.py  (key routes added to routes/crypto.py)
backend/app/labs/lab03_passwords.py  datasets/common_passwords.txt
frontend/src/pages/Login.jsx  Password.jsx
tests/api/test_auth.py  tests/labs/test_lab03.py
```

**Tasks**
1. Users: Argon2id hashes; JWT (`PG_SECRET_KEY`, 30 min); lockout after 5 failed logins for 5 minutes. `/api/auth/register`, `/login`, `/me`.
2. Password lab: `/api/password/analyze` (length, classes, entropy = length × log2(pool), common-list check, patterns, score 0–4, crack time at 10¹⁰ guesses/s); `/hash-demo` (MD5, SHA-256, salted SHA-256, bcrypt, Argon2id with timings — show salted hashes differ each run); `/generate` (`secrets`, length/classes, passphrase option).
3. Key vault: `/api/crypto/keys` GET/POST/DELETE (auth). Private PEM encrypted with AES-GCM using `PG_MASTER_KEY`. List never returns private keys. App refuses to start in `PG_ENV=prod` without a valid master key.
4. Frontend login page, token in memory/localStorage, protected routes for key vault; Password page in Digital Security.

**Tests** — register/login/me; wrong password 401; lockout after 5 tries; DB contains no plaintext password; analyzer scores `password` weak and a 16-char mixed password strong; vault list hides private key.

**Done checklist**
- [x] Tests pass, earlier tests pass
- [x] Tracker + Build Log updated

---

### PHASE 9 — Overview dashboard + CIA Triad (Lab 01)
**Goal:** the landing dashboard, powered by the real crypto engine.

**Files** `backend/app/labs/lab01_cia.py`, `backend/app/routes/dashboard.py`, `frontend/src/pages/Overview.jsx`, `components/StatTile.jsx`, `tests/labs/test_lab01.py`

**Tasks**
1. CIA check: **C** = AES-GCM encrypt/decrypt a test string; **I** = SHA-256 then flip a byte, confirm mismatch; **A** = DB query + latency. `POST /api/dashboard/cia-check` logs result.
2. `GET /api/dashboard/overview`: stat tiles (scans, crypto ops, threats found, risks), security score 0–100, 7-day activity chart, recent activity, CIA status, lab coverage (which of 13 labs used).
3. UI: score ring, 3 CIA pillars, line chart, activity feed, lab coverage grid.

**Done checklist**
- [x] CIA check shows 3 green pillars
- [x] Tests pass, earlier tests pass
- [x] Tracker + Build Log updated

---

### PHASE 10 — Threats library & Steganography (Labs 02, 12)
**Files** `labs/lab02_threats.py`, `labs/lab12_stego.py`, `routes/digital.py`, `datasets/threats.json`, `pages/Threats.jsx`, `pages/Stego.jsx`, `pages/DigitalSecurity.jsx`, tests.

**Tasks**
1. Threat library (≥ 12: virus, worm, trojan, ransomware, spyware, phishing, spear-phishing, MITM, DoS, SQLi, XSS, social engineering): description, example, prevention, related lab. `GET /api/threats`.
2. Vulnerability checklist (15 yes/no) → `POST /api/threats/checklist` → score + Low/Medium/High + advice.
3. Steganography: PNG only (reject JPEG with explanation); 32-bit length header then UTF-8 bytes in RGB LSBs; capacity = `w×h×3/8 − 4`. `/api/stego/capacity`, `/hide` (optional AES password = encrypt-then-hide), `/reveal`. UI shows original vs stego image and amplified difference.

**Tests** — hide/reveal identical; encrypted hide needs right password; over-capacity rejected; JPEG rejected; checklist scoring.

**Done checklist**
- [x] Tests pass, earlier tests pass · Tracker + Build Log updated

---

### PHASE 11 — Malware file scanner (Lab 09)
**Files** `labs/lab09_malware.py`, `routes/scanner.py` (file part), `models/scan.py`, `datasets/bad_hashes.txt`, `pages/ThreatScanner.jsx` (file tab), tests.

**Tasks**
1. `POST /api/scanner/file` (≤ 20 MB, in memory, never executed or saved): SHA-256 + MD5, bad-hash match, **EICAR** test string, risky extensions (`.exe .bat .cmd .scr .js .vbs .ps1`), double extension (`invoice.pdf.exe`), Shannon entropy > 7.2 → "possibly packed/encrypted".
2. Verdict Clean / Suspicious / Malicious with reasons list; saved in `scans` table (hash, not content).

**Tests** — EICAR → Malicious; `invoice.pdf.exe` → Suspicious; plain text → Clean; hash in list → Malicious.

**Done checklist**
- [x] Tests pass, earlier tests pass · Tracker + Build Log updated

---

### PHASE 12 — ML phishing detector (Lab 10)
**Files** `ml/features.py`, `ml/train.py`, `ml/predict.py`, `labs/lab10_phishing.py`, `routes/scanner.py` (url/email), `routes/email_url.py`, `datasets/phishing_urls.csv`, `datasets/phishing_emails.csv`, `pages/EmailUrl.jsx`, `pages/ThreatScanner.jsx` (URL/email tabs + metrics), tests.

**Tasks**
1. URL features: length, dots, hyphens, `@`, IP host, HTTPS, subdomain depth, suspicious TLD, brand word in subdomain, digit ratio, entropy, URL shortener.
2. Email features: TF-IDF body + urgency words count, links count, sender/display mismatch, "verify your account" patterns.
3. `python -m app.ml.train`: 80/20 split, Logistic Regression + Random Forest, print accuracy/precision/recall/F1 + confusion matrix, save best to `models/*.joblib` and metrics to `models/metrics.json`. If no dataset is present, generate a small labelled sample so the pipeline still runs, and say so in the Build Log (user should add a public dataset and cite it).
4. `POST /api/scanner/url`, `/scanner/email` → `{label, probability, reasons[]}`; `GET /api/scanner/model-metrics`.
5. UI: input, big verdict badge, probability bar, reasons list, metrics page with confusion matrix.

**Tests** — features on `http://192.168.1.1/login@paypal` flag IP and `@`; predict returns label + reasons; metrics file exists after training.

**Done checklist**
- [ ] Model trained and metrics shown · Tests pass · Tracker + Build Log updated

---

### PHASE 13 — Network security & Firewall simulator (Labs 07, 08)
**Files** `labs/lab07_network.py`, `labs/lab08_firewall.py`, `routes/network.py`, `models/firewall.py`, `pages/NetworkSecurity.jsx`, `pages/Firewall.jsx`, tests.

**Tasks**
1. `GET /api/network/info` (hostname — the manual's `socket.gethostname()` — and local IP); `POST /dns` (A/MX lookup); `POST /ports` only for hosts in `PG_ALLOWED_SCAN_HOSTS`, ≤ 20 ports, 1 s timeout; common-ports reference table.
2. Firewall: rules `{order, action, direction, protocol, src (IP/CIDR), port|range, enabled}`, CRUD at `/api/firewall/rules`, default policy; `POST /api/firewall/simulate` with packets → matched rule + decision (first match wins). Presets: block Telnet, web only, block IP range.

**Tests** — port check on non-allowed host → 400; CIDR matching; first-match order; default policy applied.

**Done checklist**
- [ ] Tests pass, earlier tests pass · Tracker + Build Log updated

---

### PHASE 14 — Risk assessment & policies (Lab 13)
**Files** `labs/lab13_risk.py`, `models/risk.py`, `routes/risk.py`, `pages/RiskAssessment.jsx`, `components/HeatMap.jsx`, tests.

**Tasks**
1. Risk = Likelihood (1–5) × Impact (1–5): 1–4 Low, 5–9 Medium, 10–16 High, 20–25 Critical. CRUD `/api/risks`, treatment accept/mitigate/transfer/avoid.
2. `GET /api/risks/heatmap` → 5×5 counts; UI colour heat map.
3. `POST /api/risks/policy` → password, acceptable-use and backup policy text from templates.

**Tests** — level boundaries (4 Low, 5 Medium, 16 High, 20 Critical); heat map counts.

**Done checklist**
- [ ] Tests pass, earlier tests pass · Tracker + Build Log updated

---

### PHASE 15 — Security reports, settings & final polish
**Files** `services/report.py`, `routes/reports.py`, `routes/settings.py`, `pages/Reports.jsx`, `pages/Settings.jsx`, final `README.md`.

**Tasks**
1. PDF report (reportlab): CIA status, crypto usage per cipher, scans and verdicts, risk heat map, activity timeline. `/api/reports/generate`, list, download.
2. Settings: default cipher, theme accent, clear activity history (confirm), model retrain button.
3. Coverage: `python -m pytest tests --cov=app.crypto --cov=app.labs --cov-report=term-missing` ≥ 80 %.
4. README: features per lab, screenshots, setup, dataset citation, test instructions.
5. Run every earlier phase's Verify commands one final time.

**Done checklist**
- [ ] All tests green, coverage ≥ 80 %
- [ ] All 13 labs visible as working features
- [ ] README complete · Tracker shows all ✅ DONE

---

## 📒 PART D — BUILD LOG  ← the AI appends one entry per phase

```
### Phase N — <name> — <date>
- Built: ...
- Tests: X passed
- Decisions / notes: ...
```

### Phase 1 — Classical ciphers I: Reverse, Caesar, Playfair — 2026-12-02
- Built: `crypto/utils.py` (ALPHABET, shift_letter, letters_only, gcd, extended_gcd,
  mod_inverse, check_mode, step), `classical/reverse.py`, `classical/caesar.py`
  (encrypt/decrypt/explain + brute_force + crack), `classical/playfair.py` (key_square,
  prepare, encrypt, decrypt, clean_decrypted, explain), `analysis/frequency.py` (English
  frequency table, letter_counts, chi_squared).
- Tests: 96 passed (`python -m pytest tests/crypto -v`): all B5 vectors for Reverse,
  Caesar and both Playfair vectors; 50-string round-trips (Caesar × all 25 shifts, Playfair
  with random keys, Reverse); crack recovers shifts 1/3/7/13/19/25 (confidence 0.92).
- Decisions / notes:
  - Built **before Phase 0** at the user's request. Only the minimal scaffold Phase 1 needs
    was created: `pytest.ini`, `backend/app/__init__.py`, the `crypto/`, `crypto/classical/`
    and `crypto/analysis/` packages, and `backend/venv` with only pytest installed.
    Phase 0 (FastAPI + React app, requirements.txt, .env.example, .gitignore, README,
    `crypto/modern/`) is still TODO.
  - Playfair: when the letter that needs a filler is X itself, Q is used. This covers the
    odd-length pad as well as doubled letters, so a pair never holds two equal letters
    (`BOX` → `BO XQ`). `clean_decrypted` also removes these Q fillers.
  - Playfair `decrypt` rejects ciphertext with an odd number of letters; `encrypt`/`decrypt`
    reject text with no letters.
  - Caesar shift must be an `int` from 1 to 25 (bool/float/str rejected). `crack` confidence =
    (runner-up χ² − best χ²) / runner-up χ², a 0–1 heuristic. `brute_force`, `crack` and
    `chi_squared` raise `ValueError` on text with no letters.
  - Each cipher module has a `SECURITY_NOTE`; `explain()` ends with a "Security" step that
    contains "Educational — not secure" (R8). Playfair step positions are 0-based in `data`
    (for UI highlighting), 1-based in the human `detail` text.
  - Added `tests/crypto/test_utils.py` (not in the phase file list) to cover `utils.py`,
    including `mod_inverse`, which Affine (Phase 2) and textbook RSA (Phase 5) will use.
  - Environment: Python 3.14.3, pytest 9.2.0.

### Phase 0 — Project scaffold — 2026-12-02
- Built: FastAPI backend: `config.py` (pydantic-settings, `PG_` prefix), `database.py`
  (engine, `SessionLocal`, `Base`, `get_db`), `main.py` (CORS from settings, tables created at
  startup), `routes/system.py` (`/`, `/api/health`, `/api/labs`, `/api/labs/{n}`),
  `labs/catalog.py` (13 labs), `crypto/modern/` package, `requirements.txt`, `.env.example`.
  React 18 + Vite frontend: Sidebar (9 sections), Topbar (polls `/api/health` every 15 s:
  green "API online" / red "Not connected"), Card, a placeholder page per section,
  `services/api.js`, `styles/theme.css` (dark theme), Vite `/api` proxy. `.gitignore`, `README.md`.
- Tests: 105 passed (9 new in `tests/api/test_system.py` + 96 from Phase 1). `npm run build`
  passes. Checked live: `/docs` → 200; `/api/health` ok directly and through the Vite proxy;
  browser screenshots show the sidebar + green "API online", red "Not connected" when the
  backend is stopped, and no horizontal scroll at 360–390 px wide.
- Decisions / notes:
  - Built after Phase 1 at the user's request; Phase 1's `pytest.ini`, packages and venv were reused.
  - Lab catalog field `phase` is a list of ints because some labs span phases
    (Lab 04 → `[1, 2, 3, 4]`, Lab 11 → `[3, 5]`).
  - `PG_CORS_ORIGINS` / `PG_ALLOWED_SCAN_HOSTS` stay comma-separated strings, read through the
    `cors_origin_list` / `allowed_scan_host_list` properties. Secrets are `SecretStr`. `.env` is
    always read from `backend/`, whatever the working directory.
  - `/api/health` returns 503 with `"status": "degraded"` if the database query fails.
  - Added `tests/conftest.py`: tests use an in-memory SQLite DB (StaticPool), so they never touch
    `phishguard.db`.
  - Frontend files beyond the list: `src/sections.js` (one list of the 9 sections used by the
    Sidebar, Topbar and pages), `components/LabList.jsx` + `components/SectionPlaceholder.jsx`
    (placeholder pages show their section's labs from `/api/labs`), `pages/NotFound.jsx`,
    `public/favicon.svg`. The Cryptography Center placeholder is `pages/crypto/CryptoHome.jsx`
    so Phase 7 fills it in place.
  - `react-router-dom` 7.18.7 instead of 6.x: npm audit reports high-severity advisories for
    every 6.x release, and v7 supports React 18. Recharts is added in the first phase that
    draws a chart.
  - Versions: Python 3.14.3, fastapi 0.165, starlette 1.10, SQLAlchemy 2.1.9, pydantic 2.14,
    uvicorn 0.55, cryptography 51; Node 24.15, vite 6.4.6, react 18.3.1.
  - Known warning: Starlette 1.10's TestClient prefers the `httpx2` package and warns when it
    uses `httpx`. Kept `httpx` as specified; tests pass.

### Phase 2 — Classical ciphers II + Encoding — 2026-12-02
- Built: `classical/vigenere.py` (+ `estimate_key_length` via index of coincidence),
  `classical/affine.py` (extended-Euclid inverse table in `explain`), `classical/rail_fence.py`
  (zig-zag grid in `explain`), `classical/columnar.py` (`column_order`, `remove_padding`),
  `classical/atbash.py`, `modern/encoding.py` (Base64 / Hex / Binary over UTF-8; `encode` /
  `decode` return `{format, mode, output, note}` with the "Encoding is NOT encryption" note).
  Small additions to Phase 1 modules: `utils.map_letters` (used by Affine and Atbash) and
  `frequency.index_of_coincidence` + `ENGLISH_IC` / `RANDOM_IC`.
- Tests: 242 passed in total (`tests/crypto`: 233, of which 137 are new; `tests/api`: 9). B5
  vectors for Vigenère, Affine, Rail Fence and Atbash; invalid keys (Affine a=13, empty Vigenère
  key, 1 rail, ...); 50-string round-trips for every cipher (Affine over all 312 keys, Rail Fence
  over 2–10 rails); encoding round-trips with Urdu and emoji text. Key-length estimate finds
  3, 5, 7 and 8-letter keys on a 713-letter paragraph.
- Decisions / notes:
  - Vigenère and Columnar keys: letters only after trimming outer spaces (any digit, inner space
    or symbol → `ValueError`), case-insensitive. Columnar keys need at least 2 letters.
  - Affine: `a` must be one of the 12 values from 1–25 coprime with 26 (so a = 27 is rejected
    too), `b` from 0–25; bool/float/str keys rejected.
  - Rail Fence and Columnar move every character, spaces and punctuation included, so Rail Fence
    round-trips exactly. Columnar pads with `X` and `decrypt` returns the padded text (like
    Playfair's raw output); `remove_padding` / the explain "cleaned" value drop at most
    key-length − 1 trailing X's as a best guess. Round-trip test: `decrypt(encrypt(x)) == x + padding`.
  - Columnar check vector (not in B5): `WEAREDISCOVEREDFLEEATONCE` + `ZEBRAS` →
    `EVLNXACDTXESEAXROFOXDEECXWIREE` (the Wikipedia example with X padding).
  - `estimate_key_length` returns `{"length", "scores"}` and picks the shortest length whose
    average IC is ≥ 90 % of the best, because multiples of the true length score just as high.
    It needs at least 20 letters.
  - Encoding decoders ignore whitespace and reject bad input or non-UTF-8 bytes with a clear
    `ValueError`.

### Phase 3 — Hashing & integrity — 2026-12-02
- Built: `modern/hashing.py` — `hash_text`, `hash_bytes`, `hash_file` (64 KB chunks) for md5,
  sha1, sha256, sha512, sha3_256 and blake2b; `compare` (constant-time); `avalanche`;
  `hmac_create` / `hmac_verify` (HMAC-SHA256). `analysis/entropy.py` — `shannon` (0–8 bits/byte).
- Tests: 315 passed in total (73 new: 62 hashing, 11 entropy). B5 SHA-256 and MD5 vectors,
  published empty-string digests for all six algorithms, RFC 4231 HMAC-SHA256 test case 2;
  file hash == text hash for the same bytes, including a 3 × 64 KB + 123-byte file that is
  checked to be read in 64 KB pieces; avalanche("Hello", "hello") lands between 30 % and 70 %;
  HMAC verify is False for a changed message, wrong key or malformed tag; entropy of
  `b"AAAA"` = 0 and of `os.urandom(4096)` > 7.5.
- Decisions / notes:
  - Hashing and HMAC use Python's `hashlib` / `hmac` (standard library, backed by OpenSSL)
    rather than the `cryptography` package: R3 names AES, RSA, signatures and KDFs, this phase
    asks for `hmac.compare_digest`, and the Lab 11 manual code uses `hashlib`. Nothing is
    hand-rolled.
  - Hash results are `{algorithm, name, hash, bits, broken, security_note, size}`. MD5 and
    SHA-1 have `broken: true` and their `security_note` ends with "Educational — not secure"
    (R8); they are created with `usedforsecurity=False` so they still work under FIPS mode.
  - Algorithm names are case-insensitive and ignore "-" / "_" (`SHA-256`, `sha3-256` work).
  - `compare` ignores case and surrounding spaces. `hmac_verify` returns False (never raises)
    for a wrong or malformed tag; an empty HMAC key raises `ValueError`. HMAC accepts text
    (UTF-8) or bytes.
  - `avalanche` always uses SHA-256 and also returns `diff_bits` (256-character "0"/"1" XOR
    map for the Phase 7 visual) and `input_differing_bits` (1 for "Hello" vs "hello").
  - `shannon` raises `TypeError` for text (it needs bytes) and returns 0 for empty data.

### Phase 4 — AES-256-GCM symmetric encryption — 2026-12-02
- Built: `modern/aes.py` — `generate_key`, `derive_key` (Scrypt n=2¹⁵ r=8 p=1 by default,
  PBKDF2-HMAC-SHA256 600 000 iterations as option), `encrypt_text` / `decrypt_text`
  (password or key), `encrypt_file` / `decrypt_file` (PGAI header), `ecb_demo`, and
  `DecryptionError`.
- Tests: 369 passed in total (54 new in `tests/crypto/test_aes.py`). Round-trips with password,
  Base64 key and raw key bytes (including empty, Urdu/emoji and 10 000-char text); same
  plaintext twice → different tokens and nonces; wrong password / wrong key → `DecryptionError`;
  one flipped byte in the version, salt, nonce, ciphertext or tag → `DecryptionError`; 1 MB
  random file round-trip; bad PGAI magic and truncated files rejected; ECB demo shows identical
  blocks while GCM shows none; both KDFs match Python's independent `hashlib.scrypt` /
  `hashlib.pbkdf2_hmac`.
- Before this phase: confirmed the Columnar known-answer test (`WEAREDISCOVEREDFLEEATONCE` +
  `ZEBRAS` → `EVLNXACDTXESEAXROFOXDEECXWIREE`) already exists in `tests/crypto/test_columnar.py`
  (added in Phase 2) and passes; no change needed.
- Decisions / notes:
  - The whole header (version ‖ salt ‖ nonce, plus "PGAI" for files) is passed to GCM as
    associated data, so tampering with any header byte is detected too — including the salt,
    which a raw-key token otherwise ignores.
  - `encrypt_text` always uses Scrypt for passwords (it has no `kdf` argument); PBKDF2 is
    available through `derive_key(..., kdf="pbkdf2")` for teaching/comparison. With a raw key
    the 16-byte salt field is still random, so both modes share one format.
  - `DecryptionError` subclasses `ValueError` (Phase 6 maps both to HTTP 400). A tag mismatch
    gives exactly "Decryption failed: wrong key or data was modified"; malformed tokens, a
    missing PGAI header or an unknown version byte raise `DecryptionError` with a similar short
    message. Bad arguments (both/neither of password and key, empty password, key not 32 bytes
    of Base64) raise plain `ValueError`.
  - `ecb_demo(text, repeats=3)` pads the text with spaces to whole 16-byte blocks, repeats it
    2–8 times, encrypts with AES-ECB and AES-GCM under a random key, and returns hex blocks plus
    repeated-block counts, `insecure: true` and an "Educational — not secure" note.
  - Added a source-scan test (in `test_aes.py`) that fails if any file in `crypto/` imports
    `random`, FastAPI/Starlette, SQLAlchemy, Pydantic or the app's DB/route modules, so R2 and R4
    are checked on every test run.
  - Timing on this machine: Scrypt ≈ 100 ms, PBKDF2 (600 000) ≈ 340 ms per derivation.

### Phase 5 — RSA, Hybrid encryption & Digital Signatures — 2026-12-02
- Before this phase: added the Columnar row to table B5 (`WEAREDISCOVEREDFLEEATONCE`, key
  `ZEBRAS`, X padding → `EVLNXACDTXESEAXROFOXDEECXWIREE`).
- Built: `modern/rsa.py` — `generate_keypair` (2048/3072, e = 65537, optional password),
  `encrypt` / `decrypt` (RSA-OAEP SHA-256 + MGF1-SHA256, Base64), `max_plaintext_bytes`,
  PEM loaders with friendly errors (`load_public_key`, `load_private_key`,
  `load_rsa_public_key`, `load_rsa_private_key`, `export_keypair`), `textbook` and `is_prime`.
  `modern/hybrid.py` — `encrypt` / `decrypt` with the `{wrapped_key, nonce, ciphertext}`
  package. `modern/signatures.py` — `generate_signing_keypair` (ed25519 / rsa-pss), `sign`,
  `verify`.
- Tests: 484 passed in total (115 new: 62 RSA, 20 hybrid, 33 signatures). RSA round-trips at
  2048 and 3072 bits; the size limit is exact (190 / 318 bytes fit, one byte more is rejected
  with a "use Hybrid" message, counted in UTF-8 bytes); textbook B5 vector (n = 3233,
  φ = 3120, d = 2753, c = 2790, decrypts to 65) plus 3/11/3/4 → c = 31; hybrid round-trip
  on 5 000 chars; wrong private key and tampering with any package field fail; signatures
  valid → True, one changed character / wrong public key / tampered or malformed signature
  → False, for both algorithms.
- Decisions / notes:
  - Key pairs are returned as dicts: RSA `{bits, public_pem, private_pem, encrypted}`,
    signing `{algorithm, public_pem, private_pem, encrypted}`. Private keys are PKCS#8,
    encrypted with `BestAvailableEncryption` when a password is given (an empty password is
    rejected). Clear `ValueError`s for a missing, wrong or unneeded key password and for
    wrong key types (e.g. an Ed25519 key passed to RSA encryption).
  - RSA `decrypt`, `hybrid.decrypt` reuse `aes.DecryptionError` with the same message
    "Decryption failed: wrong key or data was modified".
  - `hybrid.encrypt` returns the package as a dict (JSON-ready); `hybrid.decrypt` accepts the
    dict or its JSON text. Its docstring notes that hybrid encryption gives confidentiality
    only — sign as well to prove the sender.
  - `signatures.sign` picks the algorithm from the key type (Ed25519 → Ed25519, RSA → RSA-PSS
    with SHA-256, MGF1 and `PSS.MAX_LENGTH` salt) and returns Base64. `verify` returns False
    for any bad signature (wrong, tampered, malformed, non-text, other algorithm) and only
    raises `ValueError` when the public KEY itself is unusable. RSA-PSS key size can be 2048
    (default) or 3072.
  - `textbook(p, q, e, m)` checks primes by trial division (up to 10⁹), p ≠ q, 1 < e < φ with
    gcd(e, φ) = 1 (the error suggests the smallest valid e, e.g. "Try e = 7"), and 0 ≤ m < n;
    returns all values, explained steps, `insecure: true` and an "Educational — not secure" note.

### Phase 6 — Cryptography API routes — 2026-12-02
- Built: `routes/crypto.py` (30 endpoints under `/api/crypto`, grouped into 7 tags in `/docs`),
  `schemas/crypto.py` (request/response models with R6 limits), `models/activity.py`
  (`activity_logs` table) + `models/__init__.py`, `services/activity.py` (`log_activity`).
  Extra files: `services/crypto_catalog.py` (classical-cipher registry, `/ciphers` list,
  `/compare` benchmark), `security/limits.py` (body-size middleware, in-memory uploads,
  `read_upload`), `errors.py` (400 / 422 handlers). `config.py` gained `max_upload_mb`
  (`PG_MAX_UPLOAD_MB=10`, added to `.env.example`); `main.py` wires it all up.
- Tests: 552 passed in total (68 new in `tests/api/test_crypto_routes.py`): encrypt + decrypt
  round-trip through the API for all 8 classical ciphers (B5 vectors), Caesar crack and
  bruteforce, encoding / hashing / avalanche / HMAC, AES text round-trip (password and key),
  wrong password → 400 with the exact message, AES file round-trip with download headers,
  RSA keygen + encrypt/decrypt, textbook RSA, hybrid on 5 000 chars, sign/verify valid and
  tampered for both algorithms, 404 for unknown cipher / format, 422 for oversized text,
  10 MB limit, and the no-secrets check below. Also checked live with uvicorn: `/docs`
  lists all 30 crypto endpoints; a 2 MB file round-trips; 10 MB + 1 byte and 12 MB → 413.
- User requirements for this phase, and how they are met:
  - **No plaintext, passwords or private keys logged or stored.** `log_activity` has no
    free-text parameter: `detail` is always exactly `{cipher, mode, input_length}` and every
    name must be a short lowercase identifier (anything else raises `TypeError`). Secrets are
    `SecretStr` in the request models (masked as `**********` if ever printed) and only travel
    in request bodies, never URLs. The 422 handler does not echo submitted values (FastAPI's
    default would). Uploaded file names are not logged. A test dumps the whole database and
    the captured Python logs after many operations and finds none of the plaintext, passwords,
    key passwords, HMAC key, file name, private-key text or rejected input; the live run
    confirmed the same for the real `phishguard.db`, and uvicorn's log shows only method, path
    and status.
  - **10 MB upload limit.** `PG_MAX_UPLOAD_MB=10`. `BodySizeLimitMiddleware` answers 413 for
    bodies over 10 MB + 64 KB of form overhead — at once from `Content-Length`, or while
    streaming for chunked uploads (tested without a Content-Length header). `read_upload`
    enforces exactly 10 MB per file (10 MB accepted, 10 MB + 1 byte → 413
    "File too large — the limit is 10 MB."). Starlette's spool threshold is raised above the
    limit (`keep_uploads_in_memory`), so uploads are processed in memory and never written to a
    temporary file on disk.
  - **Generated private keys are returned, not kept.** `/aes/key`, `/rsa/keygen` and
    `/sign/keygen` return the key once with a note that it is not stored; nothing is saved
    (the DB dump test checks for "PRIVATE KEY"). Every `/api/crypto` response carries
    `Cache-Control: no-store`. `/compare` creates its benchmark keys per request and discards them.
- Decisions / notes:
  - Oversized FILES return 413 (Payload Too Large) rather than 422, because they are rejected
    by size before any field validation; oversized TEXT fields return 422 as specified.
  - Missing key parameters for a cipher (e.g. Caesar without `shift`) → 422 "Caesar needs: shift.";
    unknown encoding format → 404 like an unknown cipher.
  - `ValueError` (including `DecryptionError`) → 400 via a global handler; a Pydantic
    `ValidationError` reaching it returns a generic 422 so input values are never shown.
  - Field limits: plaintext/messages 10 000 chars; encoded input 400 000 (binary of a
    10 000-char text is that long); AES/hybrid ciphertext 60 000; PEM 10 000; passwords and
    keys 1 024; ECB demo text 256.
  - Activity rows: `section` "crypto", `action` = tool group (classical, aes, rsa, ...),
    `lab_number` per tool. `user_id` is a plain nullable integer until users exist (Phase 8).
    A database error while logging is swallowed (logged without user data) so it never breaks
    the tool.
  - File downloads: `application/octet-stream`; encrypt → `<name>.pgenc`, decrypt → original
    name (or `decrypted-<name>`). File names are reduced to a safe base name (no path parts,
    quotes or `<>:|?*`) with an RFC 5987 `filename*` for non-ASCII names.
  - `/compare` returns 18 rows (8 classical + Base64, MD5, SHA-256, HMAC, AES with key, AES
    with password, RSA-OAEP, hybrid, Ed25519, RSA-PSS) with key space, security bits and ms per
    1 KB; RSA-OAEP has no speed because it cannot encrypt 1 KB (max 190 bytes).
  - Phase 11's file scanner allows 20 MB; when it is built, the body-size limit will need a
    per-route value.

### Phase 7 — Cryptography Center UI — 2026-12-02
- Built: `pages/crypto/` — `CryptoHome` (14 tool cards in 7 groups, lab badge + Educational /
  Secure tag, "Compare all ciphers" banner), `CipherPage` (shared layout), `Caesar` (wheel +
  alphabet rows + Attack tab: brute-force table and auto-crack with confidence meter),
  `Playfair` (5×5 square highlighting the selected digraph and rule), `Vigenere` (shift table),
  `Affine` (extended-Euclid inverse table), `RailFence` (zig-zag grid), `Columnar` (key/rank
  grid), `Atbash`, `Reverse`, `Encoding`, `Hashing` (text / file + expected-hash match /
  avalanche bit grid / HMAC), `AES` (text with password or generated key, file encrypt/decrypt
  downloads, ECB vs GCM blocks), `RSA` (keygen, encrypt, decrypt, textbook RSA), `Hybrid`,
  `Signatures` (VALID / INVALID badge, Tamper, Restore), `Compare` (Recharts). Components:
  `ModeToggle`, `ResultPanel`, `CipherStepper` (+ generic `StepData` renderer), `KeySquare`,
  `AlphabetWheel`, `RailGrid`, `CopyButton`, `SecurityNote`. `services/api.js` gained
  `cryptoApi` (all 30 endpoints, multipart uploads, file downloads, readable 422 messages).
  Extra files: `components/ToolHeader.jsx`, `PemBox.jsx`, `PasswordInput.jsx`,
  `VerdictBadge.jsx`, `pages/crypto/tools.js` (tool catalog), `pages/crypto/KeyPairCard.jsx`
  (shared keygen card), `utils/download.js`. Backend: CORS now exposes `Content-Disposition`
  so download file names are readable cross-origin (+1 test → 553 backend tests passing).
- Verify: `npm run build` passes with no errors or warnings (Compare is a separate lazy chunk).
  The manual Verify was automated with Playwright driving the installed Microsoft Edge against
  the running app (script kept outside the repo): **23/23 checks passed** — all 8 classical
  ciphers encrypt → "Send to decrypt" → original text (Playfair shows `INSTRUMENTSX` plus the
  cleaned best guess `INSTRUMENTS`; Columnar likewise without the X padding); Playfair
  `MONARCHY` / `INSTRUMENTS` → `GATLMZCLRQXA` with I,N highlighted → G,A; Caesar auto-crack and
  25-row brute force; encoding round-trips (Urdu + emoji) in all 3 formats; AES password and
  key round-trips, wrong password → red "Decryption failed: wrong key or data was modified";
  file → `report.txt.pgenc` (PGAI) → identical `report.txt`; 10 MB + 1 byte rejected; ECB shows 2
  repeated blocks, GCM 0; RSA keygen/encrypt/decrypt and textbook n=3233 c=2790 m=65; hybrid
  401-char round trip; signatures VALID → Tamper → INVALID → Restore → VALID for Ed25519 and
  RSA-PSS; SHA-256("Hello"), avalanche 48.8 %, HMAC valid → edited → invalid; Compare renders
  both charts, tooltip and 18-row table; no horizontal scroll at 390 px. Screenshots reviewed.
  Only console message: the browser's own log of the intentional wrong-password 400.
- Decisions / notes:
  - Recharts pinned to **3.10.1** (`--save-exact`, plus `react-is` 18.3.1): the 3.11.x line was
    days old with three quick patch releases; 3.10.1 has been stable since July. npm audit: 0.
  - Charts follow the data-viz rules: speed and key space are two separate single-series charts
    (never one dual-axis chart); speed uses a log scale (values span ~10 000×); bars ≤ 20 px with
    4 px rounded ends, hairline grid, value-first hover tooltips, and the full table as the
    accessible equivalent. Data marks use `#3987e5`, which passed the palette validator against
    the card surface — the app's accent cyan failed the lightness band, so it is kept for UI
    chrome only. ECB blocks and avalanche bits use emphasis (one hue vs. neutral) plus labels /
    a legend, never colour alone.
  - Keys, passwords and private keys live only in React state — never localStorage or other
    browser storage — and PEM boxes warn that the server keeps nothing.
  - "Send to decrypt" moves the output to the input, flips the mode and runs immediately.
  - Files over 10 MB are rejected in the browser before uploading (same message as the server).
  - Topbar breadcrumb stays "Cryptography Center" on every tool page; each tool page has its own
    back link, title, lab badge and tag.

### Phase 8 — Auth, password security & key vault — 2026-12-02
- Pre-check (user request): confirmed the crypto log stores only cipher name, mode and input
  length, and that private keys are never saved. `log_activity` is the only code that writes to
  the database (no file writes anywhere); the real `phishguard.db` had one table,
  `activity_logs` (127 rows), every `detail` exactly `{cipher, mode, input_length}`, and no PEM
  marker, password or test plaintext in a full dump; the Phase 6 privacy tests pass.
- Built: `models/user.py` (`User`, `LoginAttempt`), `models/key.py` (`StoredKey`),
  `security/passwords.py` (Argon2id + NIST-style policy), `security/tokens.py` (HS256 JWT),
  `security/deps.py` (`get_current_user`, `no_store`), `routes/auth.py` (`/register`, `/login`,
  `/me`), `routes/password.py` (`/analyze`, `/hash-demo`, `/generate`), vault routes in
  `routes/crypto.py` (`GET/POST /api/crypto/keys`, `POST /keys/{id}/export`,
  `DELETE /keys/{id}`), `labs/lab03_passwords.py`, `datasets/common_passwords.txt` (403
  entries); frontend `pages/Login.jsx`, `pages/Password.jsx`. Extra files:
  `security/vault.py` (AES-GCM for vault keys), `services/auth.py` (sign-in + lockout logic),
  `schemas/auth.py`, `schemas/password.py`, `datasets/wordlist.txt` (794 words for
  passphrases), `frontend/src/auth/AuthContext.jsx` (session + `RequireAuth`),
  `pages/crypto/KeyVault.jsx`; `config.check_settings()` runs at startup.
- Tests: 645 passed in total (92 new: 45 in `tests/api/test_auth.py`, 47 in
  `tests/labs/test_lab03.py`). `npm run build` passes. Browser check in Edge (Playwright, script
  outside the repo): 14/14 — protected route → /login, register → vault, save a generated RSA
  pair → listed without the private key, reveal needs the account password (wrong → refused),
  delete, sign out, identical error for wrong username / wrong password, lockout message on the
  6th try, case-insensitive sign-in surviving a reload, analyzer, hashing demo, generator, no
  horizontal scroll at 390 px. Real DB afterwards: Argon2id hash only, no PEM marker or
  private-key text anywhere. Browser-test accounts were then removed from the dev database.
- User requirements for this phase, and how they are met:
  - **JWT secret from .env.** Tokens are signed with `PG_SECRET_KEY` only. The app refuses to
    start (any environment) if it is a placeholder or shorter than 32 characters — verified by
    launching uvicorn with `PG_SECRET_KEY=change-me` ("Application startup failed"). The
    placeholder values in the git-ignored `backend/.env` were replaced with freshly generated
    `PG_SECRET_KEY` (64 chars) and `PG_MASTER_KEY` (32 random bytes, Base64); values never printed.
  - **Reject alg "none".** `decode_access_token` checks the header first and accepts only
    `HS256`, then calls `jwt.decode(..., algorithms=["HS256"])` requiring `exp`, `iat`, `sub`.
    Tests: `none` / `None` / `NONE` tokens, an HS512 token with the right secret, a token signed
    with another secret, a tampered payload and an expired token all get the same 401.
  - **Same error for wrong username and wrong password.** Both return 401
    `"Invalid username or password."` with identical headers; unknown usernames also run a
    throw-away Argon2 verification so response time does not reveal which accounts exist.
  - **Temporary lockout.** 5 consecutive failures lock a username for 5 minutes (429 + Retry-After).
    The lock is never extended by more attempts, expires by itself (tested by moving the clock),
    and resets the counter; a successful sign-in also resets it. Unknown usernames are tracked
    and locked the same way (`login_attempts` table), so the lockout reveals nothing either.
  - **Generator uses `secrets`.** Characters come from `secrets.choice`, the shuffle uses
    `secrets.randbelow` (Fisher–Yates), passphrase words use `secrets.choice`. A test counts
    the calls, and an AST scan confirms no module in `backend/app` imports `random`.
- Decisions / notes:
  - Key vault vs. "private keys never saved": key generation still stores nothing. The vault
    stores a key only when a signed-in user explicitly saves it; the private PEM is encrypted
    with AES-256-GCM under `PG_MASTER_KEY` with the owner's id as associated data (a row moved to
    another account will not decrypt). Listing never returns private keys; revealing one
    (`POST /keys/{id}/export`, not in the original spec) requires the account password again and
    counts toward the lockout. A PEM password is used only to check the pair and never stored.
    Without a valid master key the vault refuses private keys (503) but still stores public keys;
    in `PG_ENV=prod` the app refuses to start without it.
  - Password policy (NIST SP 800-63B style): 10–128 characters, not on the common list, not
    containing the username — no forced composition rules. Usernames: 3–32 of `[A-Za-z0-9_.-]`,
    case-insensitive (stored lowercase). Duplicate username → 409.
  - Login uses the OAuth2 password form (`username`, `password` form fields) so the /docs
    "Authorize" button works. Tokens: HS256, 30 minutes, `sub`, `type`, `iat`, `exp`, `jti`.
  - Analyzer: entropy = length × log2(pool) (26/26/10/33, +100 for non-ASCII); a common password
    scores 0; each predictable pattern (repeats, sequences, keyboard runs, years, digits-only,
    common word + suffix, leet-speak of a common word) costs 10 bits; score thresholds
    28/36/60/80 bits; under 8 characters is capped at "Weak"; crack time = 2^bits / 2 / 10¹⁰ s.
  - Hashing demo hashes twice with MD5, SHA-256, salted SHA-256, bcrypt (cost 12) and Argon2id
    (64 MiB, t=3, p=4), with timings; bcrypt input is cut to 72 bytes (bcrypt 5 refuses longer)
    and the response says so.
  - Activity log: auth events (`register`, `success`, `failure`, `locked`) and password-lab uses are
    logged with `input_length` 0 — not even a password's length is recorded — and no usernames.
  - Frontend session: the token is kept in memory and mirrored to `sessionStorage` (per tab,
    cleared when the tab closes) and is dropped automatically when it expires or the server
    answers 401. "Save to key vault" appears on the RSA / Hybrid / Signatures key cards when
    signed in. Generator → "Check strength" analyses immediately.
  - Digital Security now links to the Password page; threats and steganography cards say
    "Coming in Phase 10".

### Phase 9 — Overview dashboard + CIA Triad — 2026-12-02
- Built: `labs/lab01_cia.py` (live CIA Triad check), `routes/dashboard.py`
  (`POST /api/dashboard/cia-check`, `GET /api/dashboard/overview`), `pages/Overview.jsx`,
  `components/StatTile.jsx`. Extra files: `services/dashboard.py` (all overview aggregation),
  `schemas/dashboard.py`, `components/ScoreRing.jsx`, `components/ActivityChart.jsx` (lazy-loaded),
  `tests/api/test_dashboard.py`.
- Tests: 666 passed in total (21 new: 10 in `tests/labs/test_lab01.py`, 11 in
  `tests/api/test_dashboard.py`). `npm run build` passes. Browser check in Edge (Playwright, script
  outside the repo): 5/5 — Overview loads (13 lab cells, risks tile "—"), **Run CIA check shows 3
  green pillars** with every sub-check passing (score 51 → 92 on a fresh pass), chart has 7 points,
  a crosshair tooltip and a 7-row table view, a Caesar encryption elsewhere moves the crypto-ops
  tile, feed and Lab 05 cell, no horizontal scroll at 390 px; no console errors.
- CIA check (each pillar passes only if all of its checks pass):
  - Confidentiality: AES-256-GCM round trip with a fresh random key — ciphertext does not contain
    the message, the right key decrypts it, a different key is refused.
  - Integrity: SHA-256 of a test record twice (same digest), then with one bit flipped (mismatch,
    via the constant-time `hashing.compare`).
  - Availability: `SELECT 1` against the database, answered and under 500 ms.
  Tests also force each pillar to fail (wrong decryption, a comparison that misses tampering, a
  database that is down or too slow). The test message, key and record are never returned or
  stored; the result is logged as section "dashboard", lab 1, mode "pass"/"fail", input length 0.
- Overview (all computed from the activity log):
  - Tiles: scans (section "scanner"), crypto operations (section "crypto"), threats found (scanner
    rows with mode malicious / suspicious / phishing), open risks = `null` (shown as "—" with
    "arrives in Phase 14") rather than a made-up 0.
  - Security score 0–100 with its breakdown returned and shown: CIA check 40 (fresh pass = 40,
    pass older than 24 h = 20, fail / never = 0), key-vault encryption 15, account protection 15,
    no recent threats 15 (−5 per threat in 7 days), lab coverage 15 × labs used / 13.
  - 7 days of action counts (UTC days, zero-filled), last 10 activity items with readable labels
    (no user ids or secrets), last CIA status, and per-lab usage counts for all 13 labs.
- Decisions / notes:
  - Data-viz rules: the score is a ring meter in the status colours with icon + label (Good ≥ 80,
    Fair ≥ 50, At risk); stat tiles use sentence-case labels and "—" for missing data; the
    7-day chart is one series (no legend; title names it) with a 2 px line, 8 px markers with a
    surface ring, a 10 % area wash, a hairline grid, clean 1/2/5×10ⁿ y-ticks, a value-first
    crosshair tooltip and a "View as table" twin; lab coverage uses emphasis (used vs. not used)
    with text labels and a legend.
  - The chart is lazy-loaded so Recharts is not on the landing page's critical path (Vite now
    shares one Recharts chunk between the Overview chart and the Compare page).
  - The CIA check runs only when the user presses "Run CIA check" (it is logged each time).
  - Visual fixes after reviewing screenshots: "/ 100" no longer overlaps the score, y-ticks are
    round numbers, and the three pillars fit on one row at desktop width.

### Phase 10 — Threats library & Steganography — 2026-12-03
- Built: `labs/lab02_threats.py`, `labs/lab12_stego.py`, `routes/digital.py`
  (`GET /api/threats`, `GET`/`POST /api/threats/checklist`, `POST /api/stego/capacity`,
  `/api/stego/hide`, `/api/stego/reveal`), `datasets/threats.json` (16 threats),
  `pages/Threats.jsx`, `pages/Stego.jsx`, `pages/DigitalSecurity.jsx` (now links all three tools).
  Extra files: `schemas/digital.py`, `tests/api/test_digital.py`. `numpy>=1.26` added to
  `requirements.txt` (already installed as a scikit-learn dependency; now imported directly).
- Tests: 740 passed in total (74 new: 16 in `tests/labs/test_lab02.py`, 42 in
  `tests/labs/test_lab12.py`, 16 in `tests/api/test_digital.py`). `npm run build` passes. Browser
  check in Edge (Playwright, script outside the repo): 9/9 — 16 threat cards with category filter
  and search; checklist with three "no" answers → Medium risk 74/100 with 3 pieces of advice;
  hide without password (warning shown, original / stego / amplified difference, download
  `gradient-stego.png`, reveal identical); hide with password (reveal asks for it, wrong password
  refused, right one reveals); black, gradient and palette images → "No hidden message found";
  JPEG explained on selection; palette and RGBA round-trips; no horizontal scroll at 390 px.
  The downloaded RGBA result was checked: still RGBA, alpha byte-identical, colour change ≤ 1;
  the palette result came back as RGB.
- Lab 02: 16 threats (the 12 required plus keylogger, brute force / credential stuffing, insider
  threat, zero-day), each with description, real example, ≥ 2 prevention steps and related lab
  (validated on load). Checklist: 15 yes/no questions weighted 3 / 2 / 1 (total 34);
  score = 100 × weight of "yes" / 34; Low ≥ 80, Medium 50–79, High < 50; advice for every "no",
  most important first, each linked to the relevant tool. Answers must be strict JSON booleans
  (422 otherwise); every question must be answered and unknown ids are rejected (400).
- Lab 12 — user requirements for this phase, and how they are met:
  - **"No hidden message found", never a 500.** The 32-bit length header must be > 0 and fit the
    image's capacity; the payload must decode as UTF-8 and contain no control characters (other
    than tab / newline) — otherwise `400 "No hidden message found in this image."`. Damaged PNGs,
    non-PNG files and Pillow's decompression-bomb error (a PNG claiming 30 000 × 30 000 pixels)
    are also clean 400s; the 10-megapixel limit is checked from the header before any pixels are
    decoded. Tested on a solid image, 20 random-noise images, a palette image, forged headers,
    invalid UTF-8 and control characters, at module and HTTP level.
  - **Palette → RGB, RGBA alpha untouched.** P images (and L, 1, I, …) are converted to RGB before
    embedding; RGBA stays RGBA and LA / PA become RGBA, and only the R, G, B values are ever
    written — tests assert the alpha channel is byte-identical (palette transparency is not kept
    when a P image becomes RGB).
  - **UI note that no password means no encryption.** The Hide form shows "Hiding is not
    encrypting… anyone who extracts the hidden bits can read it" whenever the password is empty,
    and an "Encrypt-then-hide is on" note when one is set; the reveal result also says whether the
    message was encrypted.
- Decisions / notes:
  - Layout exactly as specified: 32-bit big-endian length, then the payload, in R, G, B LSBs in
    pixel order; capacity = w × h × 3 / 8 − 4. Encrypt-then-hide stores `PGAI-ENC:` + the
    AES-256-GCM token from `aes.encrypt_text` (Scrypt password), so reveal can ask for the password.
  - JPEG is refused with an explanation (lossy compression destroys LSBs). Uploads use the same
    10 MB in-memory limit as the crypto tools (Phase 6 requirement) plus the R6 10-megapixel limit.
  - `/hide` returns JSON with the stego PNG and an amplified-difference PNG (white = a value changed
    by 1) in Base64, statistics and a `<name>-stego.png` file name; the UI shows original / stego /
    difference side by side and offers download and "Try revealing it".
  - Hidden messages and passwords are never stored or logged (tested with a DB dump); activity rows
    record section "stego" / "threats", lab 12 / 2, and the message length for hides only.

### Phase 11 — Malware file scanner — 2026-12-04
- Built: `labs/lab09_malware.py`, `routes/scanner.py` (`POST /api/scanner/file`), `models/scan.py`
  (`scans` table), `datasets/bad_hashes.txt`, `pages/ThreatScanner.jsx` (file tab; the URL & email
  tab says "Coming in Phase 12"). Extra files: `schemas/scanner.py`, `tests/labs/test_lab09.py`,
  `tests/api/test_scanner.py`. `config.py` gained `scanner_max_upload_mb` (`PG_SCANNER_MAX_UPLOAD_MB`,
  default 20, in `.env.example`); the body-size middleware takes per-path limits
  (`ROUTE_UPLOAD_LIMITS` in `main.py`). Frontend: `scannerApi` + `SCANNER_MAX_UPLOAD_MB` in
  `services/api.js`, scanner styles in `theme.css`.
- Tests: 811 passed in total (71 new: 51 in `tests/labs/test_lab09.py`, 20 in
  `tests/api/test_scanner.py`). `npm run build` passes. The "never spooled to disk" test was shown
  to be able to fail: with a 1 MB spool its rollover spy fires.
- Browser check in Edge (Playwright, script and scratch database outside the repo): plain text →
  Clean; 64 KB random `.dat` → Suspicious (entropy 8.00, never Malicious); random-pixel PNG →
  Clean with one entropy note; 15 MB file accepted; 20 MB + 1 refused before upload; RTL demo at
  390 px → Suspicious with the name shown as `invoice[U+202E]fdp.exe` and "looks like
  invoiceexe.pdf", no raw U+202E on screen; no horizontal scroll at 390 px; URL tab placeholder.
  Server log: scanner 20 MB → 200, 20 MB + 1 → 413, `/crypto/hash/file` 11 MB → 413. Scratch DB
  after the run: `scans` columns `id, sha256, verdict, created_at` only; activity details only
  `{"cipher": "file-scan", "mode": <verdict>, "input_length": 0}`; no file name or content anywhere.
  **Not checked in the browser:** the EICAR, known-bad-hash, double-extension, disguised-program
  and desktop RTL demos. The machine's antivirus (AVG Free WebShield) intercepts Edge's traffic to
  localhost; when the EICAR demo was uploaded it answered 403 itself ("malicious content blocked",
  the request never reached uvicorn) and then blocked every upload to
  `http://localhost:5173/api/scanner/file`. The block was left in place. Those cases are covered
  by the pytest suite, and the result layout was re-checked with in-process `scan()` results served
  inside the browser.
- User requirements for this phase, and how they are met:
  - **20 MB for the scanner only.** `/api/scanner/file` allows 20 MB; every other route keeps 10 MB
    (tested on both sides of each limit, with and without Content-Length). Multipart spooling
    stays in memory up to the larger limit.
  - **EICAR never on disk.** The 68-byte string is assembled at runtime from fragments
    (`eicar_bytes()`), and in the UI from character codes. Its SHA-256
    `275a021b…51fd0f` and MD5 `44d88612…abb02f` are in `bad_hashes.txt`. A test scans every
    source, dataset, test, compiled `.pyc` and `frontend/dist` file for the contiguous string.
  - **In memory only; only the hash and verdict recorded.** Files are read as bytes, never saved
    or executed; the `scans` table stores SHA-256 + verdict + time, and the activity log the verdict
    with input length 0. A test proves an upload never rolls over to a temporary file.
  - **Entropy caps at Suspicious.** Only a known-bad hash or the EICAR signature gives Malicious.
    Entropy > 7.2 is Suspicious at most, only a note for formats compressed by nature (ZIP, PNG,
    JPEG, MP4, …), and not judged below 1 KB.
  - **U+202E trick.** Right-to-left overrides and the other bidi controls in a file name are
    flagged Suspicious, the name is echoed with them shown as `[U+202E]`, and `apparent_name`
    says how it would look on screen.
- Decisions / notes:
  - Seven checks: known-bad hash, EICAR signature, risky extension, double extension, right-to-left
    override, disguised program (MZ/PE or ELF content behind another extension), entropy. The real
    type is detected from the first bytes; archives are not unpacked.
  - Bidi control characters are written as escapes (`\u202e`) in all source files, never raw
    ("Trojan Source", CVE-2021-42574). A test enforces this for `.py`, `.js`, `.jsx`, `.css`,
    `.md`, `.txt`, `.json` and `.html` files.
  - The demo buttons build harmless test files in the browser: EICAR, a text line whose hash is on
    the list, `invoice.pdf.exe`, the RTL name, MZ/PE headers named `.pdf`, random bytes, plain text.
  - A 403 without the API's `detail` now reads "Blocked before it reached PhishGuard AI (403):
    security software or a proxy…"; the scanner adds that antivirus web protection blocks EICAR
    uploads on purpose. Before, it said only "Request failed (403)."

---

## 🎤 PART E — Viva demo script (after Phase 15)
1. Overview → run CIA check (Lab 01).
2. Caesar `HELLO` shift 3 → `KHOOR`, then Attack tab cracks it (Lab 05).
3. Playfair `MONARCHY` → key square and digraph rules (Lab 06).
4. AES-GCM encrypt with password; change one character → decryption fails.
5. RSA/Hybrid keygen → encrypt → decrypt.
6. Signature valid → tamper → INVALID (Lab 11).
7. Hide an encrypted message in a PNG (Lab 12).
8. Phishing URL scan with reasons (Lab 10).
9. Risk heat map → download PDF report (Lab 13).
