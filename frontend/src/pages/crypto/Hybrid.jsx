import { useState } from "react";
import { Lock, LockOpen } from "lucide-react";
import { base64Bytes, ByteMap, Flow, Instrument, Stage } from "../../components/Instrument.jsx";
import CopyButton from "../../components/CopyButton.jsx";
import PasswordInput from "../../components/PasswordInput.jsx";
import ResultPanel from "../../components/ResultPanel.jsx";
import SecurityNote from "../../components/SecurityNote.jsx";
import ToolHeader from "../../components/ToolHeader.jsx";
import { cryptoApi, MAX_TEXT } from "../../services/api.js";
import KeyPairCard from "./KeyPairCard.jsx";

const SAMPLE =
  "Hybrid encryption is how TLS and PGP protect real messages. RSA alone can only encrypt about 190 bytes, " +
  "so a fresh random AES-256 key encrypts the whole message with AES-GCM, and RSA-OAEP encrypts just that " +
  "32-byte key. Only the holder of the RSA private key can unwrap the AES key — and only the AES key can " +
  "decrypt the message. This paragraph is far too long for RSA on its own, but no problem here.";

const HOW = [
  "Make a fresh random AES-256 key (the one-time session key).",
  "Encrypt the message with AES-256-GCM under that key.",
  "Encrypt (wrap) the 32-byte session key with the recipient's RSA public key.",
  "Send the package { wrapped_key, nonce, ciphertext }.",
];

const utf8Length = (text) => new TextEncoder().encode(text).length;

/** The package's real fields, decoded from its JSON (null if it is not a valid package). */
function packageParts(packageText) {
  try {
    const pkg = JSON.parse(packageText);
    const parts = ["wrapped_key", "nonce", "ciphertext"].map((name) => [name, base64Bytes(pkg[name])]);
    if (parts.some(([, bytes]) => !bytes)) return null;
    return Object.fromEntries(parts);
  } catch {
    return null;
  }
}

export default function Hybrid() {
  const [keys, setKeys] = useState(null);
  const [text, setText] = useState(SAMPLE);
  const [publicPem, setPublicPem] = useState("");
  const [packageText, setPackageText] = useState("");
  const [privatePem, setPrivatePem] = useState("");
  const [keyPassword, setKeyPassword] = useState("");
  const [decrypted, setDecrypted] = useState(null);
  const [encError, setEncError] = useState(null);
  const [decError, setDecError] = useState(null);
  const [loading, setLoading] = useState(null);

  function acceptKeys(newKeys, password) {
    setKeys(newKeys);
    setPublicPem(newKeys.public_pem);
    setPrivatePem(newKeys.private_pem);
    setKeyPassword(password);
    setPackageText("");
    setDecrypted(null);
  }

  async function encrypt(e) {
    e.preventDefault();
    setLoading("encrypt");
    setEncError(null);
    try {
      const result = await cryptoApi.hybridEncrypt(text, publicPem);
      setPackageText(JSON.stringify(result.package, null, 2));
      setDecrypted(null);
    } catch (err) {
      setEncError(err.message);
    } finally {
      setLoading(null);
    }
  }

  async function decrypt(e) {
    e.preventDefault();
    setDecError(null);
    let pkg;
    try {
      pkg = JSON.parse(packageText);
    } catch {
      setDecError("The package must be valid JSON with wrapped_key, nonce and ciphertext.");
      return;
    }
    setLoading("decrypt");
    try {
      setDecrypted((await cryptoApi.hybridDecrypt(pkg, privatePem, keyPassword)).text);
    } catch (err) {
      setDecrypted(null);
      setDecError(err.message);
    } finally {
      setLoading(null);
    }
  }

  const parts = packageParts(packageText);
  const packed = parts && new Uint8Array([...parts.wrapped_key, ...parts.nonce, ...parts.ciphertext]);

  return (
    <div className="page">
      <ToolHeader title="Hybrid encryption (RSA + AES)" lab={11} secure
                  intro="Fast AES-256-GCM for the message, RSA-OAEP only for the AES key — messages of any length, and only the private key can open them." />

      <Instrument>
        <KeyPairCard title="1. Generate the recipient's RSA key pair" filePrefix="hybrid" keys={keys}
                     onKeys={acceptKeys} generate={(password) => cryptoApi.rsaKeygen(2048, password)} />

        <Stage n={2} label="Encrypt">
          <form className="form" onSubmit={encrypt}>
            <label className="field">
              <span className="field-label">
                Message <span className={`counter ${text.length > MAX_TEXT ? "over" : ""}`}>{text.length} / {MAX_TEXT}</span>
              </span>
              <textarea value={text} onChange={(e) => setText(e.target.value)} rows={5} aria-label="Message" />
            </label>
            <label className="field">
              <span className="field-label">Recipient's public key (PEM)</span>
              <textarea value={publicPem} onChange={(e) => setPublicPem(e.target.value)} rows={4} className="pem"
                        spellCheck={false} aria-label="Public key PEM" placeholder="-----BEGIN PUBLIC KEY-----" />
            </label>
            <div className="form-actions">
              <button type="submit" className="btn btn-primary"
                      disabled={loading !== null || !publicPem || text.length > MAX_TEXT}>
                <Lock size={16} aria-hidden="true" /> Encrypt
              </button>
            </div>
          </form>
          <ResultPanel error={encError} loading={loading === "encrypt"} />
        </Stage>

        <Stage n={3} label="The envelope">
          <div className="lanes">
            <div className="lane">
              <span className="lane-name">Message lane</span>
              <Flow lit={Boolean(parts)} label="Message lane" nodes={[
                { k: "Message", v: `${utf8Length(text)} bytes`, note: "any length" },
                { k: "AES-256-GCM", v: "Encrypt", note: "under the session key + 12-byte nonce" },
                { k: "ciphertext", v: parts ? `${parts.ciphertext.length} bytes` : null, note: "message + 16-byte tag" },
              ]} />
            </div>
            <div className="lane">
              <span className="lane-name">Key lane</span>
              <Flow lit={Boolean(parts)} label="Key lane" nodes={[
                { k: "Session key", v: "32 bytes", note: "fresh and random, used once" },
                { k: "RSA-OAEP", v: "Wrap", note: "with the recipient's public key" },
                { k: "wrapped_key", v: parts ? `${parts.wrapped_key.length} bytes` : null, note: "only the private key unwraps it" },
              ]} />
            </div>
          </div>
          {packed ? (
            <ByteMap bytes={packed} label="the package, decoded from its JSON" fields={[
              { name: "wrapped_key", size: parts.wrapped_key.length, tone: "amber" },
              { name: "nonce", size: parts.nonce.length, tone: "random" },
              { name: "ciphertext", size: null, tone: "acc" },
            ]} />
          ) : (
            <p className="stage-empty">Encrypt a message to see the real package: wrapped key, nonce and ciphertext.</p>
          )}
          <ol className="how-list">{HOW.map((step) => <li key={step}>{step}</li>)}</ol>
        </Stage>

        <Stage n={4} label="Decrypt" className="stage-output">
          <form className="form" onSubmit={decrypt}>
            <div className="field">
              <span className="field-label">
                Package (JSON) — edit any character to see tampering detected
                <CopyButton text={packageText} />
              </span>
              <textarea value={packageText} onChange={(e) => setPackageText(e.target.value)} rows={7}
                        className="mono" spellCheck={false} aria-label="Hybrid package" />
            </div>
            <label className="field">
              <span className="field-label">Private key (PEM)</span>
              <textarea value={privatePem} onChange={(e) => setPrivatePem(e.target.value)} rows={4} className="pem"
                        spellCheck={false} aria-label="Private key PEM" placeholder="-----BEGIN PRIVATE KEY-----" />
            </label>
            <PasswordInput label="Key password (if the key is protected)" value={keyPassword} onChange={setKeyPassword} />
            <div className="form-actions">
              <button type="submit" className="btn btn-primary" disabled={loading !== null || !packageText || !privatePem}>
                <LockOpen size={16} aria-hidden="true" /> Decrypt
              </button>
            </div>
          </form>
          <ResultPanel label="Decrypted message" value={decrypted ?? undefined} error={decError}
                       loading={loading === "decrypt"} testId="hybrid-decrypted" />
        </Stage>

        <SecurityNote level="secure"
                      note="RSA-OAEP protects only the 32-byte AES key; AES-256-GCM protects the message and detects any change. This is how TLS and PGP work." />
      </Instrument>
    </div>
  );
}
