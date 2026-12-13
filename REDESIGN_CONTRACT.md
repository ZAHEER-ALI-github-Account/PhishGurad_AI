# PhishGuard AI — Redesign Feature Contract

This file defines "functionality stays the same" for the visual reinvention.
Every item below must still work after the redesign. Baseline: git commit `bdc92e8` ("before reinvention").

Rules that apply everywhere:
- `frontend/src/services/api.js`, `frontend/src/auth/AuthContext.jsx`, `frontend/src/utils/*` and the backend are **behaviour-frozen**: no change to endpoints, request bodies, timeouts, size checks, token handling or error messages.
- Every `data-testid` listed in §9 keeps its name and its meaning (what value it holds).
- Secrets (passwords, keys, PEMs) stay in React state only — never in localStorage/sessionStorage/URLs. Only the JWT session is mirrored to sessionStorage (`phishguard.session`).
- Every async action keeps its loading state, its error message (shown to the user) and its disabled-while-running guard.
- Accessible names (`aria-label`) on inputs stay meaningful; roles used for state (`role="status"`, `role="alert"`, `role="meter"`, `role="radiogroup"/"radio"`) stay.

Legend: **[API]** = backend call (method + path, via `services/api.js`), **[UI]** = client-side behaviour, **[SHOW]** = data displayed.

---

## 1. App shell (all pages)

| # | Item | Check |
|---|------|-------|
| 1.1 | [UI] Navigation reaches all 9 sections: Overview `/`, AI Threat Scanner `/scanner`, Email & URL Security `/email-url`, Cryptography Center `/crypto`, Network Security `/network`, Digital Security `/digital`, Risk Assessment `/risk`, Security Reports `/reports`, Settings `/settings` | ☑ |
| 1.2 | [UI] Current section is visibly marked as active (Overview active only on exact `/`; others active on sub-paths, e.g. `/crypto/caesar` → Cryptography Center) | ☑ |
| 1.3 | [SHOW] Current location label (section label; "Sign in" on `/login`; "Page not found" otherwise) | ☑ |
| 1.4 | [API] `GET /api/health` on load and every 15 s (5 s timeout, previous request aborted); shows **Checking API… / API online / Not connected** in a `role="status" aria-live="polite"` element | ☑ |
| 1.5 | [UI] Command menu opens with ⌘K / Ctrl+K (toggle) and from a visible search trigger (shows "⌘ K" on Mac, "Ctrl K" elsewhere) | ☑ |
| 1.6 | [UI] Command menu lists: 9 sections, "Compare all ciphers", all 15 crypto tools, Password security, Threat library, Steganography — each with label + hint | ☑ |
| 1.7 | [UI] Command menu filtering: title matches first, then description matches; "Nothing matches “q”." when empty | ☑ |
| 1.8 | [UI] Command menu keys: ↑/↓ move, Enter opens, Esc closes, click opens, click on backdrop closes, hover sets active; input focused on open; query reset on open; combobox/listbox ARIA | ☑ |
| 1.9 | [UI] Signed out: "Sign in" link to `/login` | ☑ |
| 1.10 | [SHOW] Signed in: avatar (first 2 letters of username), username (`data-testid="signed-in-user"`), Sign out button (`aria-label="Sign out"`) | ☑ |
| 1.11 | [SHOW] Footer text: "PhishGuard AI · Intelligent Cybersecurity Platform" and "SMIU · BS Artificial Intelligence · Information Security Lab" | ☑ |
| 1.12 | [UI] Compare page is lazy-loaded with a loading fallback; ActivityChart is lazy-loaded with a fallback | ☑ |

## 2. Auth (Lab 03)

| # | Item | Check |
|---|------|-------|
| 2.1 | [UI] `/login` toggle Sign in / Create account (switching clears the error) | ☑ |
| 2.2 | [UI] Username input (maxLength 32, required, autocomplete username), password with show/hide toggle | ☑ |
| 2.3 | [UI] Register mode: help text "At least 10 characters, not a common password, and not containing your username.", Confirm password field, link "Check a password's strength first" → `/digital/password` | ☑ |
| 2.4 | [UI] Register with mismatched passwords → "The two passwords do not match." (no request) | ☑ |
| 2.5 | [API] Sign in: `POST /api/auth/login` (form-urlencoded username/password) → stores `{token, username}` | ☑ |
| 2.6 | [API] Register: `POST /api/auth/register` then signs in automatically | ☑ |
| 2.7 | [UI] After success navigate to `location.state.from` or `/crypto/vault` (replace) | ☑ |
| 2.8 | [UI] Submit disabled while loading or when username/password empty; server errors shown | ☑ |
| 2.9 | [SHOW] Signed-in state on `/login`: "Signed in as {username}", 30-minute session note, "Open your key vault" → `/crypto/vault`, Sign out | ☑ |
| 2.10 | [UI] Session survives reload (sessionStorage), auto sign-out at JWT expiry, auto sign-out on 401 to a token-bearing request | ☑ |
| 2.11 | [UI] `/crypto/vault` while signed out → redirect to `/login` with `state.from`, then back after sign-in | ☑ |
| 2.12 | [SHOW] Intro text: Argon2id hashes, five wrong attempts lock for five minutes | ☑ |

## 3. Overview `/` (Lab 01)

| # | Item | Check |
|---|------|-------|
| 3.1 | [API] `GET /api/dashboard/overview` on mount (abortable); Refresh button re-fetches (spinner + disabled while loading); error shown | ☑ |
| 3.2 | [SHOW] Security score 0–100 with band: ≥80 Good, ≥50 Fair, else At risk (colour + label + icon); count-up animation; real value in `data-testid="score"`; accessible label "Security score N out of 100: Band" | ☑ |
| 3.3 | [SHOW] "X of N controls at full marks" + every score part: label, points / max, bar width = points/max, detail | ☑ |
| 3.4 | [SHOW] Loading placeholder for score before data arrives | ☑ |
| 3.5 | [SHOW] 4 KPI tiles from `data.tiles` (scans, crypto_ops, threats, risks): label, value (count-up; `null` → "—"; ≥10 000 compact format), hint, status chip (Coming soon / Needs review / All clear / Open / None open / Active / No activity yet); real value in `data-testid="stat-{key}"` | ☑ |
| 3.6 | [SHOW] "Actions per day" chart from `activity_7d` (7 days, tooltip with count + long date, nice y-ticks) + "View as table" disclosure with Day (UTC) / Actions | ☑ |
| 3.7 | [SHOW] Recent activity list (`data-testid="recent-activity"`): label, Lab NN badge if any, relative time (just now / N min ago / N h ago / N d ago); empty → "Nothing yet — try a tool in the Cryptography Center." | ☑ |
| 3.8 | [SHOW] Lab coverage: "{labs_used} of {N} labs used"; 13 cells (`data-testid="lab-{n}"`) with Lab NN, title, "used N×" / "not used yet", used state styled; each links to its section path; legend | ☑ |
| 3.9 | [API] "Run CIA check" → `POST /api/dashboard/cia-check`, then re-fetches overview; spinner/disabled while running; error shown | ☑ |
| 3.10 | [SHOW] CIA pillars (Confidentiality, Integrity, Availability; `data-testid="pillar-{name}"`): Pass / Fail / Not checked, checks list with ok/bad icons, detail + ms; before a run: the "what" description | ☑ |
| 3.11 | [SHOW] "Last check passed/FAILED {time ago}." when `data.cia` exists and no run yet this visit | ☑ |

## 4. AI Threat Scanner `/scanner` (Lab 09)

| # | Item | Check |
|---|------|-------|
| 4.1 | [UI] Tabs: File scanner / URL & email | ☑ |
| 4.2 | [UI] File input (`aria-label="File to scan"`); choosing a file scans immediately; limit text "Any file, up to 20 MB" | ☑ |
| 4.3 | [UI] Client-side size check 20 MB → "File too large — the limit is 20 MB." | ☑ |
| 4.4 | [API] `POST /api/scanner/file` (multipart `file`, 120 s timeout) | ☑ |
| 4.5 | [UI] Only the latest scan's answer is shown (stale responses ignored) | ☑ |
| 4.6 | [UI] 7 harmless demo samples built in-memory: EICAR test file, Known-bad hash, invoice.pdf.exe, Right-to-left trick, Program named .pdf, Random data (64 KB), Plain text; clicking one clears the file input, selects it (active state) and scans | ☑ |
| 4.7 | [SHOW] Selected file line (`data-testid="selected-file"`): visible name with bidi characters shown as `[U+XXXX]`, size, "test file built in your browser" for demos | ☑ |
| 4.8 | [UI] Submit button "Scan file" / "Scan again", disabled with no file or while loading | ☑ |
| 4.9 | [SHOW] In-memory-only privacy note; EICAR explanation | ☑ |
| 4.10 | [UI] 403 error → message + antivirus-blocking hint | ☑ |
| 4.11 | [SHOW] Verdict (`data-testid="scan-verdict"`, role status): Clean / Suspicious / Malicious with tone + icon, summary, "No warnings from the N checks." or "W of N checks raised a warning." | ☑ |
| 4.12 | [SHOW] Name-trick warning when `apparent_name` exists (apparent name + real extension) | ☑ |
| 4.13 | [SHOW] "Why" list (`data-testid="scan-reasons"`) and "Passed" list (`data-testid="scan-passed"`): label, status tag (Pass/Note/Suspicious/Malicious), detail | ☑ |
| 4.14 | [SHOW] File facts: file name, shown-on-screen-as (if any), real extension (or "none"), detected type, size (formatted + bytes), SHA-256 (`data-testid="scan-sha256"`) + Copy, MD5 + Copy | ☑ |
| 4.15 | [SHOW] Entropy meter (`data-testid="entropy"`, role meter 0–8): value to 2 dp, threshold marker + label, scale, "Files under 1 KB…" note when size < 1024, explanation text | ☑ |
| 4.16 | [SHOW] "What the scanner checks" explainer (7 checks + verdict rules) | ☑ |
| 4.17 | [SHOW] URL & email tab: "Coming in Phase 12" placeholder | ☑ |
| 4.18 | [API] Labs in this section: `GET /api/labs` filtered to "AI Threat Scanner" (see §8) | ☑ |

## 5. Cryptography Center

### 5.0 Landing `/crypto`
| # | Item | Check |
|---|------|-------|
| 5.0.1 | [UI] "Compare all ciphers" link → `/crypto/compare` | ☑ |
| 5.0.2 | [SHOW] 7 groups (title + blurb) with their tools: title, Lab NN, description, Secure/Educational tag; each links to `/crypto/{path}` | ☑ |

### 5.1 Shared classical cipher page (Caesar, Atbash, Affine, Vigenère, Playfair, Reverse, Rail Fence, Columnar)
| # | Item | Check |
|---|------|-------|
| 5.1.1 | [SHOW] Tool header: back link → Cryptography Center, title, Lab NN, Educational tag, intro | ☑ |
| 5.1.2 | [UI] Encrypt / Decrypt toggle (switch clears result and error); input label Plaintext/Ciphertext; counter N / 10000, over-limit disables Run + error text | ☑ |
| 5.1.3 | [API] Run → `POST /api/crypto/classical/{cipher}/{encrypt|decrypt}` with `{text, ...key}` | ☑ |
| 5.1.4 | [SHOW] Output panel (label Ciphertext/Plaintext, `data-testid="output"`, "(empty)" for ""), Copy, "Send to {other mode}" (moves output to input, flips mode, runs) | ☑ |
| 5.1.5 | [SHOW] Hint "Best guess without the filler/padding letters: …" when Result step's `cleaned` differs from output | ☑ |
| 5.1.6 | [UI] Step-by-step explainer: collapsed by default, "(N steps)", Previous/Next, "Step i of N", click a step to select; renders step data as table / grid / chips / key-value | ☑ |
| 5.1.7 | [SHOW] Security note: server's `security_note` or default "Classical ciphers are for learning only…" (educational) | ☑ |
| 5.1.8 | Caesar: shift slider + number (1–25); Cipher wheel (SVG, shift, highlighted letters) + Plain/Cipher alphabet rows | ☑ |
| 5.1.9 | Caesar Attack tab: ciphertext textarea (sample prefilled); [API] `POST …/classical/caesar/bruteforce` → table of 25 rows (rank, shift, χ² 1dp, text ≤90 chars, best row highlighted); [API] `POST …/classical/caesar/crack` → shift, confidence % meter, plaintext (`data-testid="cracked"`) | ☑ |
| 5.1.10 | Atbash: mirrored alphabet table with used letters | ☑ |
| 5.1.11 | Affine: a (with datalist of valid values + help) and b inputs; Modular inverse widget (formula, detail, Euclid table) | ☑ |
| 5.1.12 | Vigenère: key word; shift table (Plain/Key/Shift/Cipher, first 40 letters, overflow note) | ☑ |
| 5.1.13 | Playfair: key word; 5×5 key square from "Key square" step, pair chips synced with stepper selection, source/target highlight, rule text | ☑ |
| 5.1.14 | Reverse: index mapping (Index/Input/Reversed, first 40 chars, ␣ for spaces) | ☑ |
| 5.1.15 | Rail Fence: rails slider 2–10; zig-zag grid (first 60 columns) | ☑ |
| 5.1.16 | Columnar: key word; grid with key letters, ranks, rows (first 30), ␣ | ☑ |

### 5.2 Encoding `/crypto/encoding`
| # | Item | Check |
|---|------|-------|
| 5.2.1 | [UI] Encode/Decode + Base64/Hex/Binary toggles (both clear result); per-format "how" help; warning callout "Encoding is NOT encryption…" | ☑ |
| 5.2.2 | [API] `POST /api/crypto/encode/{fmt}` `{text}` / `POST /api/crypto/decode/{fmt}` `{data}`; counter only in encode mode | ☑ |
| 5.2.3 | [SHOW] Output (label "{fmt} output" / "Decoded text"), Copy, "Send to decode/encode", hint = `result.note` | ☑ |

### 5.3 Hashing & HMAC `/crypto/hashing`
| # | Item | Check |
|---|------|-------|
| 5.3.1 | [UI] Tabs Text / File / Avalanche / HMAC; algorithm select (MD5, SHA-1, SHA-256, SHA-512, SHA3-256, BLAKE2b) | ☑ |
| 5.3.2 | [API] Text: `POST /api/crypto/hash` → digest panel ("{name} · {bits}-bit digest · {size} hashed") + security note (broken → educational); "Compare all six" → 6 parallel calls → table (algorithm, bits, Broken/Secure, digest) | ☑ |
| 5.3.3 | [API] File: `POST /api/crypto/hash/file` (multipart, 10 MB check); optional expected hash → MATCH / NO MATCH verdict (`data-testid="verdict"`) | ☑ |
| 5.3.4 | [API] Avalanche: `POST /api/crypto/hash/avalanche` `{a,b}` → percent (`data-testid="avalanche-percent"`), differing/total bits, input differing bits (if not null), both hashes, 256-cell bit grid, note | ☑ |
| 5.3.5 | [API] HMAC: `POST /api/crypto/hmac/create` (disabled without key) → tag (`data-testid="mac"`) + Copy; edit received message (clears verdict); `POST /api/crypto/hmac/verify` → VALID/INVALID verdict | ☑ |

### 5.4 AES-256-GCM `/crypto/aes`
| # | Item | Check |
|---|------|-------|
| 5.4.1 | [UI] Tabs Text / File / ECB vs GCM | ☑ |
| 5.4.2 | Text: Encrypt/Decrypt + Password/Generated key toggles; [API] `POST /api/crypto/aes/key` (Generate) + Copy; [API] `POST /api/crypto/aes/encrypt` `{text, password|key}` / `…/decrypt` `{token, password|key}`; "Enter a password/key first." guard; output + Send to other mode; re-encrypt hint; GCM security note | ☑ |
| 5.4.3 | File: file input (10 MB check), name+size, password; [API] `POST /api/crypto/aes/encrypt-file` / `decrypt-file` → browser download using server filename (fallback `{name}.pgenc` / `decrypted-{name}`); success line with filename + size | ☑ |
| 5.4.4 | ECB: text (≤256), repeats slider 2–8; [API] `POST /api/crypto/aes/ecb-demo` → three block rows (plaintext / ECB with repeat count / GCM with repeat count), repeated blocks labelled with letters and highlighted, note | ☑ |

### 5.5 RSA `/crypto/rsa`
| # | Item | Check |
|---|------|-------|
| 5.5.1 | Key pair card: 2048/3072 toggle, optional key password; [API] `POST /api/crypto/rsa/keygen` `{bits, password?}` (120 s) → public + private PEM boxes (Download `.pem`, Copy, private-key warning); fills encrypt/decrypt fields | ☑ |
| 5.5.2 | Key pair card when signed in: "Save to your key vault as" (default "{prefix} key YYYY-MM-DD", max 60) → [API] `POST /api/crypto/keys` → "Saved (private key encrypted). Open the vault"; signed out: "Sign in to save…" link | ☑ |
| 5.5.3 | Encrypt: message with UTF-8 byte counter vs limit (190 / 318), public PEM; [API] `POST /api/crypto/rsa/encrypt` → ciphertext panel + "filled in below" | ☑ |
| 5.5.4 | Decrypt: ciphertext, private PEM, key password; [API] `POST /api/crypto/rsa/decrypt` → decrypted (`data-testid="rsa-decrypted"`) | ☑ |
| 5.5.5 | Textbook RSA: p, q, e, m; [API] `POST /api/crypto/rsa/textbook` → n, φ(n), d, c, decrypted m (`data-testid="textbook-{label}"`), stepper open by default, note | ☑ |

### 5.6 Hybrid `/crypto/hybrid`
| # | Item | Check |
|---|------|-------|
| 5.6.1 | How-it-works 4 steps; key pair card (RSA 2048, prefix "hybrid") | ☑ |
| 5.6.2 | Encrypt: message (counter /10000), public PEM; [API] `POST /api/crypto/hybrid/encrypt` → package JSON (pretty-printed) into decrypt textarea | ☑ |
| 5.6.3 | Decrypt: package JSON (+ Copy), invalid JSON → client error message; private PEM, password; [API] `POST /api/crypto/hybrid/decrypt` → decrypted (`data-testid="hybrid-decrypted"`) | ☑ |

### 5.7 Signatures `/crypto/signatures`
| # | Item | Check |
|---|------|-------|
| 5.7.1 | Algorithm toggle Ed25519 / RSA-PSS (clears keys) + description; [API] `POST /api/crypto/sign/keygen` | ☑ |
| 5.7.2 | Sign: message, private PEM, password; [API] `POST /api/crypto/sign` → signature (`data-testid="signature"`) | ☑ |
| 5.7.3 | Verify card (after signing): received message (edit clears verdict), public PEM; [API] `POST /api/crypto/verify` → VALID/INVALID | ☑ |
| 5.7.4 | Tamper (changes one char: digit+1, else letter+1, else append "!"; shows "Tampered with …") and verifies; Restore original (disabled when unchanged) and verifies | ☑ |

### 5.8 Key vault `/crypto/vault` (sign-in required)
| # | Item | Check |
|---|------|-------|
| 5.8.1 | [API] `GET /api/crypto/keys` on mount; count in title; loading / empty message | ☑ |
| 5.8.2 | Entry (`data-testid="vault-list"`): name, algorithm badge, fingerprint (first 32 hex in groups of 4 + "…"), saved date, private-key-stored tag | ☑ |
| 5.8.3 | Copy public key, download public .pem (sanitised filename) | ☑ |
| 5.8.4 | Reveal private key → account password → [API] `POST /api/crypto/keys/{id}/export` → PEM box; Hide private key | ☑ |
| 5.8.5 | Delete → Confirm delete / Cancel → [API] `DELETE /api/crypto/keys/{id}` → reload list | ☑ |
| 5.8.6 | Add a key form: name, public PEM, optional private PEM, PEM password shown only if private PEM contains "ENCRYPTED"; [API] `POST /api/crypto/keys`; clears + reloads | ☑ |

### 5.9 Compare `/crypto/compare`
| # | Item | Check |
|---|------|-------|
| 5.9.1 | [API] `GET /api/crypto/compare` on mount (120 s), "Run the benchmark again" with spinner + "Running live benchmark…" | ☑ |
| 5.9.2 | [SHOW] Speed chart: ms per KB, sorted ascending, **log scale**, µs/ms formatting, tooltip | ☑ |
| 5.9.3 | [SHOW] Key space chart: bits, sorted descending, 0–256 axis, tooltip | ☑ |
| 5.9.4 | [SHOW] Table: tool (+ note), category (without "classical-"), lab, security tag (Educational/Secure/Broken/Not encryption), key space, bits, per 1 KB | ☑ |

## 6. Digital Security

| # | Item | Check |
|---|------|-------|
| 6.0 | `/digital`: 3 tool links (Password security Lab 03, Threats & vulnerabilities Lab 02, Steganography Lab 12) with descriptions; labs in section | ☑ |
| 6.1 | Password `/digital/password`: back link → Digital Security; tabs Strength analyzer / Hashing demo / Generator | ☑ |
| 6.1.1 | Analyzer: [API] `POST /api/password/analyze` → 5-segment meter (`data-testid="strength"`, role meter 0–4, label + score/4), crack time (`data-testid="crack-time"`), entropy, effective bits, length, pool, formula line, class chips, common-password warning, patterns, suggestions | ☑ |
| 6.1.2 | Hashing demo: [API] `POST /api/password/hash-demo` (120 s) → table (method + note, time µs/ms, salted, same-twice tag, both hashes), bcrypt-truncated note | ☑ |
| 6.1.3 | Generator: password (length 8–64, 4 class checkboxes) / passphrase (words 4–12, separator select incl. None); [API] `POST /api/password/generate` → output (`data-testid="generated"`) labelled with entropy + detail; "Check strength" → switches to analyzer and analyses immediately | ☑ |
| 6.2 | Threats `/digital/threats`: tabs Threat library / Vulnerability checklist | ☑ |
| 6.2.1 | Library: [API] `GET /api/threats`; search (name+description+example) + category toggle (All + unique categories); "N of M threats shown"; cards (`data-testid="threat-list"`) with name, category, description, example, prevention list, related-lab link (LAB_PATHS map) | ☑ |
| 6.2.2 | Checklist: [API] `GET /api/threats/checklist`; Yes/No per question (`data-testid="checklist"`), "critical" tag for weight 3; "N of M answered"; submit disabled until all answered; Reset; [API] `POST /api/threats/checklist` `{answers:{id:bool}}` → risk result (`data-testid="risk-result"`: level + icon, score/100, secure count), 5-segment bar, summary, prioritised advice with lab links | ☑ |
| 6.3 | Stego `/digital/stego`: tabs Hide / Reveal | ☑ |
| 6.3.1 | Hide: PNG input (10 MB check) → preview + [API] `POST /api/stego/capacity` → capacity line (`data-testid="capacity"`: w×h, alpha note, capacity bytes); message with payload-byte counter (encrypted estimate when password set) vs capacity; over-capacity disables + error; encryption note (`data-testid="no-encryption-note"` when no password) | ☑ |
| 6.3.2 | [API] `POST /api/stego/hide` → facts (payload, % used, bits changed, encrypted), 3 images (original, stego `data-testid="stego-image"`, amplified diff pixelated), Download PNG (filename + size), "Try revealing it" (hands file to Reveal tab) | ☑ |
| 6.3.3 | Reveal: PNG input, optional password; [API] `POST /api/stego/reveal` → message (`data-testid="revealed"`) labelled with bytes + encrypted/not | ☑ |

## 7. Placeholder sections

| # | Item | Check |
|---|------|-------|
| 7.1 | `/email-url`, `/network`, `/risk`, `/reports`, `/settings`: icon, phase label (`formatPhases`), section label, description, "Coming soon / {label} is on the way / built in Phase N", labs in section | ☑ |
| 7.2 | `*` 404: "Page not found", "That page does not exist.", link back to Overview | ☑ |

## 8. Lab list (shared)

| # | Item | Check |
|---|------|-------|
| 8.1 | [API] `GET /api/labs` (abortable); loading "Loading labs…"; error "Could not load the labs. …"; filtered by section label; empty → "This section brings together results from all the labs." | ☑ |
| 8.2 | [SHOW] Lab card: title, Lab NN, feature, objectives list, section, phases | ☑ |

## 9. Test IDs that must survive

`signed-in-user`, `score`, `stat-{scans|crypto_ops|threats|risks}`, `recent-activity`, `lab-{1..13}`, `pillar-{confidentiality|integrity|availability}`, `selected-file`, `scan-verdict`, `scan-reasons`, `scan-passed`, `scan-sha256`, `entropy`, `output` (and custom testIds passed to the output panel: `mac`, `signature`, `rsa-decrypted`, `hybrid-decrypted`, `generated`, `revealed`), `cracked`, `verdict`, `avalanche-percent`, `textbook-{n|φ(n)|d|c|decrypted m}`, `vault-list`, `strength`, `crack-time`, `threat-list`, `checklist`, `risk-result`, `capacity`, `stego-image`, `no-encryption-note`.

## 10. Shared behaviours

| # | Item | Check |
|---|------|-------|
| 10.1 | Copy button: clipboard API with textarea fallback, "Copied" for 1.5 s, disabled when empty | ☑ |
| 10.2 | Password input: show/hide toggle with aria-label "Show/Hide {label}", autocomplete new-password | ☑ |
| 10.3 | PEM box: read-only, Download as file, Copy, private-key warning | ☑ |
| 10.4 | Count-up animations skip when `prefers-reduced-motion: reduce` | ☑ |
| 10.5 | Downloads via `saveBlob` / `saveText` (object URL revoked after 1 s) | ☑ |

## 11. Build and tests

| # | Item | Check |
|---|------|-------|
| 11.1 | `python -m pytest tests` passes (backend; unaffected by the redesign) | ☑ |
| 11.2 | `npm run build` in `frontend/` succeeds with no errors | ☑ |

---

## Verification — 2026-12-13 (Option C redesign)

All items above are ticked. How they were checked:

- **Frozen files:** `git diff bdc92e8 -- frontend/src/services/api.js frontend/src/auth/AuthContext.jsx frontend/src/utils backend` shows no change to any existing file. The only addition is a new `utils/useInteractions.js` (cursor spotlight and magnetic buttons; does nothing for touch or reduced motion).
- **§9 test ids:** all 31 still in the source, on the same values.
- **Behaviour run:** a scripted browser run (Playwright + Chrome) against the real API drives 55 checks covering §1–§7 and §10.1. It covers navigation and active state, health status, the command menu (Ctrl K, filter, empty state, Enter, Esc, query reset), sign-in redirect and return, register mismatch, signed-in state, reload persistence, sign-out, Overview data, CIA check, the EICAR and RTL scanner demos, encrypt→decrypt round trips for all 8 classical ciphers, the stepper, Caesar brute force (25 rows) and crack, encoding, avalanche, HMAC, AES text round trip and ECB, RSA keygen/encrypt/decrypt/textbook, the Hybrid round trip, sign/verify/tamper/restore, Compare, all three Password tabs including "Check strength", the threat library search, checklist submit, Stego hide → "Try revealing it" → reveal, vault add/reveal/hide/delete, the copy button, the five placeholders and the 404. **55/55 pass.**
- **Code check:** for items the run does not drive (file encrypt/hash uploads, size limits, 403 hint, download helpers, lazy loading, log-scale axis), the code paths and messages are unchanged and still wired up.
- **Accessibility:** WCAG contrast computed for every text/background token pair, all ≥ 4.5:1. The large display numerals use `--dim`, 3.4:1, which meets AA for large text. Keyboard: Tab through 14 pages, every focus stop shows a ring; the index and command menu open and close by key, with focus trapped and returned; arrow keys move segmented radios. Reduced motion: no running animations or transitions, a static score canvas, and no smooth scroll.
- **11.1** `pytest`: 811 passed. **11.2** `npm run build`: succeeds.
