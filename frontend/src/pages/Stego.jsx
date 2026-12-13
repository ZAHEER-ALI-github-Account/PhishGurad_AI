import { useEffect, useState } from "react";
import { Download, EyeOff, Lock, ScanEye, TriangleAlert } from "lucide-react";
import { Instrument, Stage } from "../components/Instrument.jsx";
import ModeToggle from "../components/ModeToggle.jsx";
import PasswordInput from "../components/PasswordInput.jsx";
import ResultPanel from "../components/ResultPanel.jsx";
import ToolHeader from "../components/ToolHeader.jsx";
import { LARGE_FILES_NOTE, LARGE_FILES_VIA_STORAGE, MAX_UPLOAD_MB, stegoApi } from "../services/api.js";
import { formatBytes, saveBlob } from "../utils/download.js";

const BACK = { to: "/digital", label: "Digital Security" };
const TABS = [
  { value: "hide", label: "Hide a message", icon: EyeOff },
  { value: "reveal", label: "Reveal a message", icon: ScanEye },
];
const ENCRYPTED_MARKER_BYTES = 9;   // "PGAI-ENC:"
const AES_OVERHEAD_BYTES = 45;      // version + salt + nonce + tag

const utf8Length = (text) => new TextEncoder().encode(text).length;

/** Bytes the hidden payload will take: the UTF-8 text, or the Base64 AES token when a password is set. */
function payloadBytes(message, encrypted) {
  const bytes = utf8Length(message);
  return encrypted ? ENCRYPTED_MARKER_BYTES + 4 * Math.ceil((AES_OVERHEAD_BYTES + bytes) / 3) : bytes;
}

function base64ToBlob(base64, type = "image/png") {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return new Blob([bytes], { type });
}

/** Required note: hiding on its own is not encryption. */
function EncryptionNote({ encrypted }) {
  if (encrypted) {
    return (
      <div className="callout callout-ok" role="note">
        <Lock size={18} aria-hidden="true" />
        <p><strong>Encrypt-then-hide is on.</strong> The message is encrypted with AES-256-GCM first, so even someone
          who extracts the hidden bits cannot read it without the password.</p>
      </div>
    );
  }
  return (
    <div className="callout callout-warn" role="note" data-testid="no-encryption-note">
      <TriangleAlert size={18} aria-hidden="true" />
      <p><strong>Hiding is not encrypting.</strong> Without a password the message is only hidden, not encrypted —
        anyone who extracts the hidden bits (for example with the Reveal tab) can read it. Add a password to encrypt
        it first.</p>
    </div>
  );
}

/** The payload against the image's capacity, to scale. */
function CapacityBar({ needed, capacity }) {
  const over = needed > capacity;
  const pct = Math.min(100, (100 * needed) / capacity);
  return (
    <figure className="cap-bar">
      <div className="cap-track" role="img" aria-label={`${needed} of ${capacity} bytes`}>
        <span className={over ? "over" : ""} style={{ width: `${Math.max(pct, 0.6)}%` }} />
      </div>
      <figcaption><strong className={over ? "alarm" : ""}>{pct < 0.1 ? "<0.1" : pct.toFixed(1)}%</strong> of the image's room —
        {" "}{needed.toLocaleString()} of {capacity.toLocaleString()} bytes</figcaption>
    </figure>
  );
}

/** The message's first bits, each going into the last bit of the next red, green or blue value. */
function BitSlots({ message }) {
  const bytes = [...new TextEncoder().encode(message)].slice(0, 3);
  const bits = bytes.flatMap((b) => [...b.toString(2).padStart(8, "0")]);
  const channels = ["R", "G", "B"];
  return (
    <figure className="bit-slots">
      <div className="bs-bytes">
        {bytes.map((b, i) => (
          <span key={i} className="bs-byte"><b>{new TextDecoder().decode(new Uint8Array([b]))}</b>{b.toString(2).padStart(8, "0")}</span>
        ))}
      </div>
      <ol className="bs-slots" aria-label="Message bits placed in colour values">
        {bits.map((bit, i) => (
          <li key={i} style={{ "--i": i }} className={`ch-${channels[i % 3].toLowerCase()}`}>
            <span className="bs-ch">{channels[i % 3]}{Math.floor(i / 3) + 1}</span>
            <span className="bs-val">xxxxxxx<b>{bit}</b></span>
          </li>
        ))}
      </ol>
      <figcaption>Each message bit replaces the last bit (xxxxxxx<b>·</b>) of one colour value — it changes by at most 1 of 255.
        R1 = red of pixel 1. (A 4-byte length header goes in first.)</figcaption>
    </figure>
  );
}

function HidePanel({ onTryReveal }) {
  const [file, setFile] = useState(null);
  const [preview, setPreview] = useState(null);
  const [info, setInfo] = useState(null);
  const [message, setMessage] = useState("Meet at the library at 5 pm.");
  const [password, setPassword] = useState("");
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => () => { if (preview) URL.revokeObjectURL(preview); }, [preview]);

  async function chooseFile(chosen) {
    setFile(chosen);
    setResult(null);
    setError(null);
    setInfo(null);
    setPreview(chosen ? URL.createObjectURL(chosen) : null);
    if (!chosen) return;
    try {
      setInfo(await stegoApi.capacity(chosen));
    } catch (err) {
      setError(err.message);
    }
  }

  async function hide(event) {
    event.preventDefault();
    setLoading(true);
    setError(null);
    try {
      setResult(await stegoApi.hide(file, message, password));
    } catch (err) {
      setResult(null);
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  const needed = payloadBytes(message, Boolean(password));
  const fits = !info || needed <= info.capacity_bytes;
  const stegoBlob = () => base64ToBlob(result.image_png_base64);

  return (
    <Instrument>
      <Stage n={1} label="Input">
        <form className="form" onSubmit={hide}>
          <label className="field">
            <span className="field-label">PNG image (up to {MAX_UPLOAD_MB} MB and 10 megapixels — processed in memory{LARGE_FILES_VIA_STORAGE ? `; ${LARGE_FILES_NOTE}` : " only"})</span>
            <input type="file" accept="image/png" onChange={(e) => chooseFile(e.target.files[0] ?? null)}
                   aria-label="Cover image" />
          </label>
          {info && (
            <p className="field-help" data-testid="capacity">
              {info.width} × {info.height} pixels{info.has_alpha ? " (with transparency — left untouched)" : ""} ·
              can hide up to <strong>{info.capacity_bytes.toLocaleString()} bytes</strong> (w × h × 3 / 8 − 4)
            </p>
          )}
          <label className="field">
            <span className="field-label">
              Message
              <span className={`counter ${fits ? "" : "over"}`}>
                {needed.toLocaleString()}{info ? ` / ${info.capacity_bytes.toLocaleString()}` : ""} bytes
              </span>
            </span>
            <textarea value={message} onChange={(e) => setMessage(e.target.value)} rows={3} maxLength={10000}
                      aria-label="Message to hide" />
          </label>
          <PasswordInput label="Password (optional — encrypts before hiding)" value={password} onChange={setPassword} />
          <EncryptionNote encrypted={Boolean(password)} />
          <div className="form-actions">
            <button type="submit" className="btn btn-primary" disabled={!file || !message || !fits || loading}>
              <EyeOff size={16} aria-hidden="true" /> Hide message
            </button>
            {!fits && <span className="field-error">Too long for this image — use a bigger image or a shorter message.</span>}
          </div>
        </form>
      </Stage>

      <Stage n={2} label="Least significant bits">
        {info ? <CapacityBar needed={needed} capacity={info.capacity_bytes} />
          : <p className="stage-empty">Choose a PNG to see how much it can hold.</p>}
        {message && (password
          ? <p className="callout callout-ok"><Lock size={16} aria-hidden="true" /> With a password, the AES-256-GCM token ({needed.toLocaleString()} bytes) is hidden instead of the text — its bits look random.</p>
          : <BitSlots message={message} />)}
      </Stage>

      <Stage n={3} label="Output" className="stage-output">
      <ResultPanel error={error} loading={loading} />
      {!result && !error && !loading && <p className="stage-empty">The image with the hidden message — and the difference you cannot see — appears here.</p>}
      {result && !loading && (
        <div className="stego-result">
          <h3 className="col-head"><span>Done — the message is inside the image</span><span>{result.encrypted ? "encrypted" : "not encrypted"}</span></h3>
          <dl className="fact-row">
            <div><dt>Hidden payload</dt><dd>{result.payload_bytes.toLocaleString()} bytes</dd></div>
            <div><dt>Capacity used</dt><dd>{((100 * result.payload_bytes) / result.capacity_bytes).toFixed(1)}%</dd></div>
            <div><dt>Colour values changed</dt><dd>{result.bits_changed.toLocaleString()}</dd></div>
            <div><dt>Encrypted</dt><dd>{result.encrypted ? "Yes" : "No"}</dd></div>
          </dl>
          <div className="stego-images three">
            <figure>
              <img src={preview} alt="Original image" />
              <figcaption>Original</figcaption>
            </figure>
            <figure>
              <img src={`data:image/png;base64,${result.image_png_base64}`} alt="Image with the hidden message"
                   data-testid="stego-image" />
              <figcaption>With hidden message — looks identical</figcaption>
            </figure>
            <figure>
              <img src={`data:image/png;base64,${result.diff_png_base64}`} alt="Amplified difference between the two images"
                   className="pixelated" />
              <figcaption>Amplified difference — white = a value changed by 1</figcaption>
            </figure>
          </div>
          <div className="form-actions">
            <button type="button" className="btn btn-primary" onClick={() => saveBlob(stegoBlob(), result.filename)}>
              <Download size={16} aria-hidden="true" /> Download {result.filename} ({formatBytes(stegoBlob().size)})
            </button>
            <button type="button" className="btn"
                    onClick={() => onTryReveal(new File([stegoBlob()], result.filename, { type: "image/png" }))}>
              <ScanEye size={16} aria-hidden="true" /> Try revealing it
            </button>
          </div>
          <p className="muted small">
            Keep it as PNG: converting to JPEG or sending it through apps that recompress images destroys the hidden bits.
          </p>
        </div>
      )}
      </Stage>
    </Instrument>
  );
}

function RevealPanel({ initialFile }) {
  const [file, setFile] = useState(initialFile);
  const [password, setPassword] = useState("");
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  async function reveal(event) {
    event.preventDefault();
    setLoading(true);
    setError(null);
    try {
      setResult(await stegoApi.reveal(file, password));
    } catch (err) {
      setResult(null);
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <Instrument>
      <Stage n={1} label="Input">
        <form className="form" onSubmit={reveal}>
          <label className="field">
            <span className="field-label">PNG image that may contain a hidden message</span>
            <input type="file" accept="image/png" aria-label="Image to reveal"
                   onChange={(e) => { setFile(e.target.files[0] ?? null); setResult(null); setError(null); }} />
          </label>
          {file && <p className="field-help">Selected: {file.name} ({formatBytes(file.size)})</p>}
          <PasswordInput label="Password (only if the message was encrypted)" value={password} onChange={setPassword} />
          <div className="form-actions">
            <button type="submit" className="btn btn-primary" disabled={!file || loading}>
              <ScanEye size={16} aria-hidden="true" /> Reveal
            </button>
          </div>
        </form>
      </Stage>
      <Stage n={2} label="Extract" className="stage-output">
      {!result && !error && !loading && <p className="stage-empty">The last bit of every colour value is read back, the length header first, then the message.</p>}
      <ResultPanel
        label={result ? `Hidden message (${result.payload_bytes} bytes${result.encrypted ? ", was encrypted" : ", was NOT encrypted"})` : undefined}
        value={result?.message}
        error={error}
        loading={loading}
        testId="revealed"
      />
      </Stage>
    </Instrument>
  );
}

export default function Stego() {
  const [tab, setTab] = useState("hide");
  const [handoff, setHandoff] = useState(null);
  return (
    <div className="page">
      <ToolHeader title="Steganography" lab={12} secure back={BACK}
                  intro="Hide a message in the least significant bit of each pixel's red, green and blue values. Each value changes by at most 1 out of 255 — invisible to the eye." />
      <ModeToggle value={tab} onChange={setTab} options={TABS} label="Tool" />
      {tab === "hide"
        ? <HidePanel onTryReveal={(file) => { setHandoff(file); setTab("reveal"); }} />
        : <RevealPanel key={handoff?.name ?? "empty"} initialFile={handoff} />}
    </div>
  );
}
