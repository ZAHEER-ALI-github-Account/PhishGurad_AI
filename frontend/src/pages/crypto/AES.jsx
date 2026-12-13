import { useState } from "react";
import { ArrowDownUp, FileLock2, FileUp, KeyRound, LayoutGrid, Play, Sparkles, Type } from "lucide-react";
import { base64Bytes, ByteMap, Flow, Instrument, Stage } from "../../components/Instrument.jsx";
import CopyButton from "../../components/CopyButton.jsx";
import ModeToggle from "../../components/ModeToggle.jsx";
import PasswordInput from "../../components/PasswordInput.jsx";
import ResultPanel from "../../components/ResultPanel.jsx";
import SecurityNote from "../../components/SecurityNote.jsx";
import ToolHeader from "../../components/ToolHeader.jsx";
import { cryptoApi, LARGE_FILES_NOTE, LARGE_FILES_VIA_STORAGE, MAX_TEXT, MAX_UPLOAD_MB } from "../../services/api.js";
import { formatBytes, saveBlob } from "../../utils/download.js";

const TABS = [
  { value: "text", label: "Text", icon: Type },
  { value: "file", label: "File", icon: FileUp },
  { value: "ecb", label: "ECB vs GCM", icon: LayoutGrid },
];
const KEY_SOURCES = [
  { value: "password", label: "Password" },
  { value: "key", label: "Generated key" },
];
/** The token layout from backend/app/crypto/modern/aes.py: version(1) ‖ salt(16) ‖ nonce(12) ‖ ciphertext ‖ tag(16). */
const TOKEN_FIELDS = [
  { name: "Version", size: 1, tone: "meta" },
  { name: "Salt", size: 16, tone: "random" },
  { name: "Nonce", size: 12, tone: "random" },
  { name: "Ciphertext", size: null, tone: "body" },
  { name: "GCM tag", size: 16, tone: "acc" },
];
const utf8Length = (text) => new TextEncoder().encode(text).length;

const GCM_NOTE =
  "AES-256-GCM with a fresh random nonce every time: secret AND tamper-evident — any change to the data is detected.";

function AesText() {
  const [mode, setMode] = useState("encrypt");
  const [source, setSource] = useState("password");
  const [password, setPassword] = useState("");
  const [key, setKey] = useState("");
  const [text, setText] = useState("Meet at the SMIU lab at 10:00 — bring the report.");
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  const secret = source === "password" ? { password } : { key };
  const tooLong = mode === "encrypt" && text.length > MAX_TEXT;

  async function run(runMode = mode, input = text) {
    setLoading(true);
    setError(null);
    try {
      const data = runMode === "encrypt"
        ? await cryptoApi.aesEncrypt({ text: input, ...secret })
        : await cryptoApi.aesDecrypt({ token: input, ...secret });
      setResult(runMode === "encrypt" ? { output: data.token, note: data.security_note } : { output: data.text });
    } catch (err) {
      setResult(null);
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  async function generateKey() {
    setError(null);
    try {
      setKey((await cryptoApi.aesKey()).key);
    } catch (err) {
      setError(err.message);
    }
  }

  function sendBack() {
    const next = mode === "encrypt" ? "decrypt" : "encrypt";
    const output = result.output;
    setMode(next);
    setText(output);
    run(next, output);
  }

  const missingSecret = source === "password" ? !password : !key;
  const tokenBytes = mode === "encrypt" ? (result ? base64Bytes(result.output) : null) : base64Bytes(text);
  const showMap = tokenBytes && tokenBytes.length >= 45;
  const keyNode = source === "password"
    ? { k: "Key", v: "Scrypt", note: "password + 16-byte salt → 256-bit key" }
    : { k: "Key", v: "256-bit key", note: "used as given; the salt is filled but unused" };
  const nodes = mode === "encrypt"
    ? [
      { k: "Plaintext", v: `${utf8Length(text)} bytes`, note: "UTF-8" },
      keyNode,
      { k: "Nonce", v: "12 bytes", note: "fresh and random every time" },
      { k: "AES-256-GCM", v: "Encrypt + tag", note: "16-byte tag over everything" },
      { k: "Token", v: result ? `${tokenBytes?.length ?? "—"} bytes` : null, note: "Base64" },
    ]
    : [
      { k: "Token", v: tokenBytes ? `${tokenBytes.length} bytes` : "not Base64", note: "salt and nonce read from it" },
      keyNode,
      { k: "GCM tag", v: "Check", note: "any change → decryption fails" },
      { k: "Plaintext", v: result ? `${utf8Length(result.output)} bytes` : null, note: "UTF-8" },
    ];

  return (
    <Instrument>
      <Stage n={1} label="Input">
        <form className="form" onSubmit={(e) => { e.preventDefault(); run(); }}>
          <div className="inline-controls wrap">
            <ModeToggle value={mode} onChange={(m) => { setMode(m); setResult(null); setError(null); }} />
            <ModeToggle value={source} onChange={setSource} options={KEY_SOURCES} label="Key source" />
          </div>
          <label className="field">
            <span className="field-label">
              {mode === "encrypt" ? "Plaintext" : "Token (Base64)"}
              {mode === "encrypt" && <span className={`counter ${tooLong ? "over" : ""}`}>{text.length} / {MAX_TEXT}</span>}
            </span>
            <textarea value={text} onChange={(e) => setText(e.target.value)} rows={4} spellCheck={false}
                      aria-label="Input text" className="instrument-text" />
          </label>
          {source === "password" ? (
            <PasswordInput value={password} onChange={setPassword} />
          ) : (
            <div className="field">
              <span className="field-label">AES-256 key (Base64, 32 bytes)</span>
              <div className="inline-controls">
                <input type="text" value={key} onChange={(e) => setKey(e.target.value)} className="mono"
                       spellCheck={false} aria-label="AES key" />
                <button type="button" className="btn btn-sm" onClick={generateKey}>
                  <Sparkles size={14} aria-hidden="true" /> Generate
                </button>
                <CopyButton text={key} />
              </div>
              <span className="field-help">The server does not keep this key. Lose it and the data is gone.</span>
            </div>
          )}
          <div className="form-actions">
            <button type="submit" className="btn btn-primary" disabled={loading || missingSecret || tooLong}>
              <Play size={16} aria-hidden="true" /> Run {mode}
            </button>
            {missingSecret && <span className="field-help">Enter a {source === "password" ? "password" : "key"} first.</span>}
          </div>
        </form>
      </Stage>

      <Stage n={2} label="AES-256-GCM">
        <Flow nodes={nodes} lit={Boolean(result)} label={`AES-256-GCM ${mode} pipeline`} />
        {showMap ? (
          <ByteMap bytes={tokenBytes} fields={TOKEN_FIELDS}
                   label={mode === "encrypt" ? "the token the server returned" : "the token you entered"} />
        ) : (
          <p className="stage-empty">Run an encryption to see the token taken apart byte by byte.</p>
        )}
      </Stage>

      <Stage n={3} label="Output" className="stage-output">
        {!result && !error && !loading && <p className="stage-empty">The {mode === "encrypt" ? "token" : "plaintext"} appears here.</p>}
        <ResultPanel
          label={mode === "encrypt" ? "Token: version ‖ salt ‖ nonce ‖ ciphertext ‖ tag (Base64)" : "Plaintext"}
          value={result?.output}
          error={error}
          loading={loading}
          actions={result && (
            <button type="button" className="btn btn-ghost btn-sm" onClick={sendBack}>
              <ArrowDownUp size={14} aria-hidden="true" /> Send to {mode === "encrypt" ? "decrypt" : "encrypt"}
            </button>
          )}
          hint={mode === "encrypt" && result
            ? "Encrypt the same text again: the token changes every time because of the random salt and nonce. Change one character of the token and decryption fails."
            : undefined}
        />
      </Stage>
      <SecurityNote note={GCM_NOTE} level="secure" />
    </Instrument>
  );
}

function AesFile() {
  const [file, setFile] = useState(null);
  const [password, setPassword] = useState("");
  const [status, setStatus] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  async function process(direction) {
    setLoading(true);
    setError(null);
    setStatus(null);
    try {
      const { blob, filename } = direction === "encrypt"
        ? await cryptoApi.aesEncryptFile(file, password)
        : await cryptoApi.aesDecryptFile(file, password);
      saveBlob(blob, filename);
      setStatus(`${direction === "encrypt" ? "Encrypted" : "Decrypted"} and downloaded ${filename} (${formatBytes(blob.size)}).`);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  const ready = file && password && !loading;
  return (
    <Instrument>
      <Stage n={1} label="Input">
        <div className="form">
          <label className="field">
            <span className="field-label">File (up to {MAX_UPLOAD_MB} MB — processed in memory, {LARGE_FILES_VIA_STORAGE ? LARGE_FILES_NOTE : "never saved on the server"})</span>
            <input type="file" onChange={(e) => { setFile(e.target.files[0] ?? null); setStatus(null); setError(null); }}
                   aria-label="File" />
          </label>
          {file && <p className="field-help">{file.name} · {formatBytes(file.size)}</p>}
          <PasswordInput value={password} onChange={setPassword} />
          <div className="form-actions">
            <button type="button" className="btn btn-primary" disabled={!ready} onClick={() => process("encrypt")}>
              <FileLock2 size={16} aria-hidden="true" /> Encrypt → .pgenc
            </button>
            <button type="button" className="btn" disabled={!ready} onClick={() => process("decrypt")}>
              <KeyRound size={16} aria-hidden="true" /> Decrypt .pgenc
            </button>
          </div>
        </div>
      </Stage>
      <Stage n={2} label="AES-256-GCM">
        <Flow lit={Boolean(status)} label="File encryption pipeline" nodes={[
          { k: "File", v: file ? formatBytes(file.size) : null, note: file ? file.name : "choose a file" },
          { k: "Key", v: "Scrypt", note: "password + random salt → 256-bit key" },
          { k: "Nonce", v: "12 bytes", note: "fresh and random" },
          { k: "AES-256-GCM", v: "Encrypt + tag", note: "in memory only" },
          { k: "Download", v: ".pgenc", note: "salt ‖ nonce ‖ ciphertext ‖ tag" },
        ]} />
      </Stage>
      <Stage n={3} label="Output" className="stage-output">
        {!status && !error && !loading && <p className="stage-empty">The encrypted or decrypted file downloads straight to your computer.</p>}
        <ResultPanel error={error} loading={loading} />
        {status && <p className="success-line" role="status">{status}</p>}
      </Stage>
      <SecurityNote note={GCM_NOTE} level="secure" />
    </Instrument>
  );
}

/** One row of 16-byte blocks; identical blocks share a letter and the emphasis colour. */
function BlockRow({ title, blocks }) {
  const counts = blocks.reduce((acc, b) => ({ ...acc, [b]: (acc[b] ?? 0) + 1 }), {});
  const letters = {};
  let next = 0;
  for (const b of blocks) {
    if (counts[b] > 1 && !(b in letters)) letters[b] = String.fromCharCode(65 + (next++ % 26));
  }
  return (
    <div className="block-row">
      <h4>{title}</h4>
      <div className="blocks">
        {blocks.map((b, i) => (
          <div key={i} className={`block ${counts[b] > 1 ? "repeat" : ""}`} title={b}>
            <span className="block-label">{letters[b] ? `Block ${letters[b]}` : `Block ${i + 1}`}</span>
            <code>{b.slice(0, 8)}…</code>
          </div>
        ))}
      </div>
    </div>
  );
}

function EcbDemo() {
  const [text, setText] = useState("YELLOW SUBMARINE");
  const [repeats, setRepeats] = useState(3);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  async function run(e) {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      setResult(await cryptoApi.ecbDemo(text, repeats));
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <Instrument>
      <Stage n={1} label="Input">
        <form className="form" onSubmit={run}>
          <p className="muted">
            The text is padded to whole 16-byte blocks and repeated, then encrypted twice with the same random key:
            once in ECB mode, once in GCM mode.
          </p>
          <label className="field">
            <span className="field-label">Text (up to 256 characters)</span>
            <input type="text" value={text} maxLength={256} onChange={(e) => setText(e.target.value)} aria-label="Demo text" />
          </label>
          <div className="field">
            <span className="field-label">Repeat it {repeats} times</span>
            <input type="range" min="2" max="8" value={repeats} onChange={(e) => setRepeats(Number(e.target.value))}
                   aria-label="Repeats" />
          </div>
          <div className="form-actions">
            <button type="submit" className="btn btn-primary" disabled={loading || !text}>
              <LayoutGrid size={16} aria-hidden="true" /> Encrypt with ECB and GCM
            </button>
          </div>
        </form>
      </Stage>
      <Stage n={2} label="Same plaintext, two modes">
        <ResultPanel error={error} loading={loading} />
        {result && !loading ? (
          <div className="ecb-compare">
            <BlockRow title="Plaintext blocks" blocks={result.plaintext_blocks} />
            <BlockRow title={`ECB ciphertext — ${result.ecb_repeated_blocks} repeated blocks: the pattern shows through`}
                      blocks={result.ecb_blocks} />
            <BlockRow title={`GCM ciphertext — ${result.gcm_repeated_blocks} repeated blocks: the pattern is hidden`}
                      blocks={result.gcm_blocks} />
            <p className="legend"><span><span className="swatch repeat-swatch" /> block that appears more than once</span></p>
            <SecurityNote note={result.security_note} level="educational" />
          </div>
        ) : (
          !loading && !error && <p className="stage-empty">Run the demo to line up the 16-byte blocks of both modes.</p>
        )}
      </Stage>
    </Instrument>
  );
}

export default function AES() {
  const [tab, setTab] = useState("text");
  return (
    <div className="page">
      <ToolHeader title="AES-256-GCM" lab={4} secure
                  intro="Symmetric encryption: the same secret key encrypts and decrypts. A password is stretched into a 256-bit key with Scrypt; GCM adds a tag so any tampering is detected." />
      <ModeToggle value={tab} onChange={setTab} options={TABS} label="Tool" />
      {tab === "text" && <AesText />}
      {tab === "file" && <AesFile />}
      {tab === "ecb" && <EcbDemo />}
    </div>
  );
}
