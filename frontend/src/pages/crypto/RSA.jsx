import { useState } from "react";
import { ArrowDown, Lock, LockOpen } from "lucide-react";
import { base64Bytes, Flow, Instrument, Stage } from "../../components/Instrument.jsx";
import CipherStepper from "../../components/CipherStepper.jsx";
import ModeToggle from "../../components/ModeToggle.jsx";
import PasswordInput from "../../components/PasswordInput.jsx";
import ResultPanel from "../../components/ResultPanel.jsx";
import SecurityNote from "../../components/SecurityNote.jsx";
import ToolHeader from "../../components/ToolHeader.jsx";
import { cryptoApi } from "../../services/api.js";
import KeyPairCard from "./KeyPairCard.jsx";

const SIZES = [
  { value: 2048, label: "2048-bit" },
  { value: 3072, label: "3072-bit" },
];
// Largest message RSA-OAEP-SHA256 can encrypt: key bytes − 2·32 − 2.
const LIMIT = { 2048: 190, 3072: 318 };

const utf8Length = (text) => new TextEncoder().encode(text).length;
const OAEP_OVERHEAD = 2 * 32 + 2;   // two SHA-256 digests + 2 bytes

/** One RSA block, to scale: the message, OAEP's fixed overhead, and the room left. */
function OaepCapacity({ bytes, keyBits }) {
  const keyBytes = keyBits / 8;
  const limit = keyBytes - OAEP_OVERHEAD;
  const over = bytes > limit;
  const used = Math.min(bytes, limit);
  return (
    <figure className="byte-map oaep">
      <div className="byte-bar" role="img"
           aria-label={`${keyBytes}-byte RSA block: message ${bytes} bytes, OAEP overhead ${OAEP_OVERHEAD} bytes, ${over ? "too long" : `${limit - bytes} bytes free`}`}>
        <span className={`byte-seg ${over ? "seg-alarm" : "seg-acc"}`} style={{ flexGrow: Math.max(used, 1) }} />
        <span className="byte-seg seg-random" style={{ flexGrow: OAEP_OVERHEAD }} />
        {!over && <span className="byte-seg seg-plain" style={{ flexGrow: Math.max(limit - bytes, 0.001) }} />}
      </div>
      <dl className="byte-fields">
        <div className={`byte-field ${over ? "seg-alarm" : "seg-acc"}`}><dt><span className="byte-swatch" />Message</dt><dd className="byte-size">{bytes} B</dd></div>
        <div className="byte-field seg-random"><dt><span className="byte-swatch" />OAEP padding</dt><dd className="byte-size">{OAEP_OVERHEAD} B</dd></div>
        <div className="byte-field seg-plain"><dt><span className="byte-swatch" />{over ? "Over by" : "Room left"}</dt><dd className="byte-size">{over ? bytes - limit : limit - bytes} B</dd></div>
      </dl>
      <figcaption>One {keyBits}-bit RSA block holds {keyBytes} bytes — at most {limit} of them can be message.</figcaption>
    </figure>
  );
}

function useAction() {
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);
  async function act(task) {
    setLoading(true);
    setError(null);
    try {
      await task();
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }
  return { error, loading, act };
}

function Textbook() {
  const [values, setValues] = useState({ p: 61, q: 53, e: 17, m: 65 });
  const [result, setResult] = useState(null);
  const { error, loading, act } = useAction();

  const field = (name, label) => (
    <label className="field" key={name}>
      <span className="field-label">{label}</span>
      <input type="number" value={values[name]} className="input-narrow" aria-label={label}
             onChange={(e) => setValues({ ...values, [name]: e.target.value === "" ? "" : Number(e.target.value) })} />
    </label>
  );

  return (
    <Stage n={5} label="Textbook RSA by hand">
      <p className="muted">
        The maths behind RSA on small numbers: n = p·q, φ(n) = (p − 1)(q − 1), d = e⁻¹ mod φ(n),
        c = m^e mod n and m = c^d mod n.
      </p>
      <form className="form" onSubmit={(e) => {
        e.preventDefault();
        act(async () => setResult(await cryptoApi.rsaTextbook(values.p, values.q, values.e, values.m)));
      }}>
        <div className="inline-controls wrap">
          {field("p", "Prime p")}
          {field("q", "Prime q")}
          {field("e", "Public exponent e")}
          {field("m", "Message m (number)")}
        </div>
        <div className="form-actions">
          <button type="submit" className="btn btn-primary" disabled={loading}>Run textbook RSA</button>
        </div>
      </form>
      <ResultPanel error={error} loading={loading} />
      {result && !loading && (
        <>
          <dl className="fact-row">
            {[["n", result.n], ["φ(n)", result.phi], ["d", result.d], ["c", result.c], ["decrypted m", result.decrypted]]
              .map(([label, value]) => (
                <div key={label}><dt>{label}</dt><dd data-testid={`textbook-${label}`}>{value}</dd></div>
              ))}
          </dl>
          <CipherStepper steps={result.steps} defaultOpen />
          <SecurityNote note={result.security_note} level="educational" />
        </>
      )}
    </Stage>
  );
}

export default function RSA() {
  const [bits, setBits] = useState(2048);
  const [keys, setKeys] = useState(null);
  const [plaintext, setPlaintext] = useState("Exam key: PG-2026 ✅");
  const [publicPem, setPublicPem] = useState("");
  const [token, setToken] = useState("");
  const [privatePem, setPrivatePem] = useState("");
  const [keyPassword, setKeyPassword] = useState("");
  const [decrypted, setDecrypted] = useState(null);
  const enc = useAction();
  const dec = useAction();

  function acceptKeys(newKeys, password) {
    setKeys(newKeys);
    setPublicPem(newKeys.public_pem);
    setPrivatePem(newKeys.private_pem);
    setKeyPassword(password);
    setToken("");
    setDecrypted(null);
  }

  const bytes = utf8Length(plaintext);
  const limit = LIMIT[keys?.bits ?? bits];
  const keyBits = keys?.bits ?? bits;
  const cipherBytes = token ? base64Bytes(token)?.length : null;

  return (
    <div className="page">
      <ToolHeader title="RSA" lab={11} secure
                  intro="Asymmetric encryption: anyone can encrypt with the public key; only the private key decrypts. Real RSA uses OAEP padding (SHA-256), so only short messages fit — use Hybrid for longer ones." />

      <Instrument>
        <KeyPairCard title="1. Generate an RSA key pair" filePrefix="rsa" keys={keys} onKeys={acceptKeys}
                     generate={(password) => cryptoApi.rsaKeygen(bits, password)}>
          <ModeToggle value={bits} onChange={setBits} options={SIZES} label="Key size" />
        </KeyPairCard>

        <Stage n={2} label="Encrypt with the public key">
          <form className="form" onSubmit={(e) => {
            e.preventDefault();
            enc.act(async () => {
              const result = await cryptoApi.rsaEncrypt(plaintext, publicPem);
              setToken(result.token);
              setDecrypted(null);
            });
          }}>
            <label className="field">
              <span className="field-label">
                Message <span className={`counter ${bytes > limit ? "over" : ""}`}>{bytes} / {limit} bytes</span>
              </span>
              <textarea value={plaintext} onChange={(e) => setPlaintext(e.target.value)} rows={2} aria-label="Message"
                        className="instrument-text short" />
            </label>
            <label className="field">
              <span className="field-label">Recipient's public key (PEM)</span>
              <textarea value={publicPem} onChange={(e) => setPublicPem(e.target.value)} rows={4} className="pem"
                        spellCheck={false} aria-label="Public key PEM" placeholder="-----BEGIN PUBLIC KEY-----" />
            </label>
            <div className="form-actions">
              <button type="submit" className="btn btn-primary" disabled={enc.loading || !publicPem}>
                <Lock size={16} aria-hidden="true" /> Encrypt
              </button>
            </div>
          </form>
        </Stage>

        <Stage n={3} label="RSA-OAEP">
          <OaepCapacity bytes={bytes} keyBits={keyBits} />
          <Flow lit={Boolean(token)} label="RSA-OAEP encryption pipeline" nodes={[
            { k: "Message", v: `${bytes} bytes`, note: "UTF-8", tone: bytes > limit ? "alarm" : "" },
            { k: "OAEP", v: "Pad + seed", note: "SHA-256, random every time" },
            { k: "Public key", v: `mᵉ mod n`, note: `${keyBits}-bit modulus n` },
            { k: "Ciphertext", v: cipherBytes ? `${cipherBytes} bytes` : null, note: "always the size of n" },
          ]} />
          <ResultPanel label="Ciphertext (Base64) — different every time because OAEP is randomised"
                       value={enc.error ? undefined : token || undefined} error={enc.error} loading={enc.loading}
                       actions={token && <span className="muted small"><ArrowDown size={14} aria-hidden="true" /> filled in below</span>} />
        </Stage>

        <Stage n={4} label="Decrypt with the private key" className="stage-output">
          <form className="form" onSubmit={(e) => {
            e.preventDefault();
            dec.act(async () => setDecrypted((await cryptoApi.rsaDecrypt(token, privatePem, keyPassword)).text));
          }}>
            <label className="field">
              <span className="field-label">Ciphertext (Base64)</span>
              <textarea value={token} onChange={(e) => setToken(e.target.value)} rows={3} className="mono"
                        spellCheck={false} aria-label="Ciphertext" />
            </label>
            <label className="field">
              <span className="field-label">Private key (PEM)</span>
              <textarea value={privatePem} onChange={(e) => setPrivatePem(e.target.value)} rows={4} className="pem"
                        spellCheck={false} aria-label="Private key PEM" placeholder="-----BEGIN PRIVATE KEY-----" />
            </label>
            <PasswordInput label="Key password (if the key is protected)" value={keyPassword} onChange={setKeyPassword} />
            <div className="form-actions">
              <button type="submit" className="btn btn-primary" disabled={dec.loading || !token || !privatePem}>
                <LockOpen size={16} aria-hidden="true" /> Decrypt
              </button>
            </div>
          </form>
          <ResultPanel label="Decrypted message" value={decrypted ?? undefined} error={dec.error} loading={dec.loading}
                       testId="rsa-decrypted" />
        </Stage>

        <SecurityNote level="secure"
                      note="RSA-OAEP with SHA-256 — secure for short messages such as keys. Its security rests on how hard it is to factor n." />

        <Textbook />
      </Instrument>
    </div>
  );
}
