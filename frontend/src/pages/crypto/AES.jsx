import { useState } from "react";
import { ArrowDownUp, FileLock2, FileUp, KeyRound, LayoutGrid, Play, Sparkles, Type } from "lucide-react";
import Card from "../../components/Card.jsx";
import CopyButton from "../../components/CopyButton.jsx";
import ModeToggle from "../../components/ModeToggle.jsx";
import PasswordInput from "../../components/PasswordInput.jsx";
import ResultPanel from "../../components/ResultPanel.jsx";
import SecurityNote from "../../components/SecurityNote.jsx";
import ToolHeader from "../../components/ToolHeader.jsx";
import { cryptoApi, MAX_TEXT, MAX_UPLOAD_MB } from "../../services/api.js";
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
  return (
    <>
      <Card>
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
                      aria-label="Input text" />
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
      </Card>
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
      <SecurityNote note={GCM_NOTE} level="secure" />
    </>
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
    <>
      <Card>
        <div className="form">
          <label className="field">
            <span className="field-label">File (up to {MAX_UPLOAD_MB} MB — processed in memory, never saved on the server)</span>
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
      </Card>
      <ResultPanel error={error} loading={loading} />
      {status && <p className="success-line" role="status">{status}</p>}
      <SecurityNote note={GCM_NOTE} level="secure" />
    </>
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
    <>
      <Card>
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
      </Card>
      <ResultPanel error={error} loading={loading} />
      {result && !loading && (
        <Card title="Same plaintext, two modes">
          <BlockRow title="Plaintext blocks" blocks={result.plaintext_blocks} />
          <BlockRow title={`ECB ciphertext — ${result.ecb_repeated_blocks} repeated blocks: the pattern shows through`}
                    blocks={result.ecb_blocks} />
          <BlockRow title={`GCM ciphertext — ${result.gcm_repeated_blocks} repeated blocks: the pattern is hidden`}
                    blocks={result.gcm_blocks} />
          <p className="legend"><span><span className="swatch changed" /> block that appears more than once</span></p>
          <SecurityNote note={result.security_note} level="educational" />
        </Card>
      )}
    </>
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
