import { useState } from "react";
import { BadgeCheck, PenLine, RotateCcw, Swords } from "lucide-react";
import Card from "../../components/Card.jsx";
import ModeToggle from "../../components/ModeToggle.jsx";
import PasswordInput from "../../components/PasswordInput.jsx";
import ResultPanel from "../../components/ResultPanel.jsx";
import SecurityNote from "../../components/SecurityNote.jsx";
import ToolHeader from "../../components/ToolHeader.jsx";
import VerdictBadge from "../../components/VerdictBadge.jsx";
import { cryptoApi } from "../../services/api.js";
import KeyPairCard from "./KeyPairCard.jsx";

const ALGORITHMS = [
  { value: "ed25519", label: "Ed25519" },
  { value: "rsa-pss", label: "RSA-PSS" },
];
const NOTE =
  "Only the private key can create this signature; anyone with the public key can check it. " +
  "Changing even one character of the message makes verification fail.";

/** Change exactly one character (a digit if there is one, else a letter) and say what changed. */
function tamperOne(text) {
  let index = text.search(/[0-9]/);
  if (index === -1) index = text.search(/[A-Za-z]/);
  if (index === -1) return { text: `${text}!`, change: "added “!” at the end" };
  const ch = text[index];
  let next;
  if (/[0-9]/.test(ch)) next = String((Number(ch) + 1) % 10);
  else if (ch === "z") next = "a";
  else if (ch === "Z") next = "A";
  else next = String.fromCharCode(ch.charCodeAt(0) + 1);
  return { text: text.slice(0, index) + next + text.slice(index + 1), change: `character ${index + 1}: “${ch}” → “${next}”` };
}

export default function Signatures() {
  const [algorithm, setAlgorithm] = useState("ed25519");
  const [keys, setKeys] = useState(null);
  const [privatePem, setPrivatePem] = useState("");
  const [publicPem, setPublicPem] = useState("");
  const [keyPassword, setKeyPassword] = useState("");
  const [message, setMessage] = useState("I, Ali, approve the Q4 security budget of 500,000 PKR.");
  const [signature, setSignature] = useState("");
  const [signedMessage, setSignedMessage] = useState("");
  const [checkMessage, setCheckMessage] = useState("");
  const [valid, setValid] = useState(null);
  const [tamperNote, setTamperNote] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  function acceptKeys(newKeys, password) {
    setKeys(newKeys);
    setPrivatePem(newKeys.private_pem);
    setPublicPem(newKeys.public_pem);
    setKeyPassword(password);
    setSignature("");
    setValid(null);
  }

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

  const sign = () => act(async () => {
    const result = await cryptoApi.sign(message, privatePem, keyPassword);
    setSignature(result.signature);
    setSignedMessage(message);
    setCheckMessage(message);
    setTamperNote(null);
    setValid(null);
  });

  const verify = (msg = checkMessage) =>
    act(async () => setValid((await cryptoApi.verify(msg, signature, publicPem)).valid));

  function tamper() {
    const { text, change } = tamperOne(checkMessage);
    setCheckMessage(text);
    setTamperNote(`Tampered with ${change}.`);
    verify(text);
  }

  function restore() {
    setCheckMessage(signedMessage);
    setTamperNote(null);
    verify(signedMessage);
  }

  return (
    <div className="page">
      <ToolHeader title="Digital signatures" lab={11} secure
                  intro="The private key signs; anyone with the public key verifies. A valid signature proves integrity, authenticity and non-repudiation." />

      <KeyPairCard title="1. Generate a signing key pair" filePrefix={algorithm} keys={keys} onKeys={acceptKeys}
                   generate={(password) => cryptoApi.signKeygen(algorithm, password)}>
        <ModeToggle value={algorithm} onChange={(a) => { setAlgorithm(a); setKeys(null); }} options={ALGORITHMS}
                    label="Algorithm" />
        <p className="field-help">
          {algorithm === "ed25519"
            ? "Ed25519: modern elliptic-curve signatures — 64-byte signatures, very fast, the same message always gives the same signature."
            : "RSA-PSS: RSA signatures with PSS padding (SHA-256, random salt) — every signature is different, all of them valid."}
        </p>
      </KeyPairCard>

      <Card title="2. Sign with the private key" icon={PenLine}>
        <form className="form" onSubmit={(e) => { e.preventDefault(); sign(); }}>
          <label className="field">
            <span className="field-label">Message</span>
            <textarea value={message} onChange={(e) => setMessage(e.target.value)} rows={2} aria-label="Message to sign" />
          </label>
          <label className="field">
            <span className="field-label">Private key (PEM)</span>
            <textarea value={privatePem} onChange={(e) => setPrivatePem(e.target.value)} rows={3} className="pem"
                      spellCheck={false} aria-label="Private key PEM" placeholder="-----BEGIN PRIVATE KEY-----" />
          </label>
          <PasswordInput label="Key password (if the key is protected)" value={keyPassword} onChange={setKeyPassword} />
          <div className="form-actions">
            <button type="submit" className="btn btn-primary" disabled={loading || !privatePem}>
              <PenLine size={16} aria-hidden="true" /> Sign
            </button>
          </div>
        </form>
        {signature && <ResultPanel label="Signature (Base64)" value={signature} testId="signature" />}
      </Card>

      <ResultPanel error={error} />

      {signature && (
        <Card title="3. Verify with the public key" icon={BadgeCheck}>
          <label className="field">
            <span className="field-label">Message received</span>
            <textarea value={checkMessage} rows={2} aria-label="Message received"
                      onChange={(e) => { setCheckMessage(e.target.value); setValid(null); setTamperNote(null); }} />
          </label>
          <label className="field">
            <span className="field-label">Signer's public key (PEM)</span>
            <textarea value={publicPem} onChange={(e) => setPublicPem(e.target.value)} rows={3} className="pem"
                      spellCheck={false} aria-label="Public key PEM" />
          </label>
          <div className="form-actions">
            <button type="button" className="btn btn-primary" disabled={loading} onClick={() => verify()}>
              <BadgeCheck size={16} aria-hidden="true" /> Verify
            </button>
            <button type="button" className="btn btn-danger" disabled={loading} onClick={tamper}>
              <Swords size={16} aria-hidden="true" /> Tamper
            </button>
            <button type="button" className="btn btn-ghost" disabled={loading || checkMessage === signedMessage}
                    onClick={restore}>
              <RotateCcw size={16} aria-hidden="true" /> Restore original
            </button>
          </div>
          {tamperNote && <p className="field-help">{tamperNote}</p>}
          <VerdictBadge valid={valid}
                        detail={valid
                          ? "The message is exactly what the key holder signed."
                          : "The message was changed, or it was not signed with this key."} />
        </Card>
      )}

      <SecurityNote level="secure" note={NOTE} />
    </div>
  );
}
