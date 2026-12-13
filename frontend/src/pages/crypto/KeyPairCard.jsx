import { useState } from "react";
import { Link } from "react-router-dom";
import { KeyRound, Vault } from "lucide-react";
import { Stage } from "../../components/Instrument.jsx";
import PasswordInput from "../../components/PasswordInput.jsx";
import PemBox from "../../components/PemBox.jsx";
import ResultPanel from "../../components/ResultPanel.jsx";
import { useAuth } from "../../auth/AuthContext.jsx";
import { vaultApi } from "../../services/api.js";

/** Size in bytes of the DER inside a PEM (Base64 body). */
function derBytes(pem) {
  const body = (pem ?? "").replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  try { return atob(body).length; } catch { return null; }
}

/** Facts read from the generated keys themselves. */
function KeyAnatomy({ keys }) {
  const protectedKey = /ENCRYPTED PRIVATE KEY/.test(keys.private_pem);
  return (
    <dl className="fact-row key-anatomy">
      {keys.bits && <div><dt>Key size</dt><dd>{keys.bits} bits</dd></div>}
      {keys.algorithm && <div><dt>Algorithm</dt><dd>{keys.algorithm}</dd></div>}
      <div><dt>Public key</dt><dd>{derBytes(keys.public_pem)} B</dd></div>
      <div><dt>Private key</dt><dd>{derBytes(keys.private_pem)} B</dd></div>
      <div><dt>Private PEM</dt><dd className={protectedKey ? "acc" : "amber"}>{protectedKey ? "Encrypted" : "Unprotected"}</dd></div>
    </dl>
  );
}

const today = () => new Date().toISOString().slice(0, 10);

/**
 * "Generate a key pair" card shared by the RSA, Hybrid and Signatures pages.
 * `generate(password)` calls the API; `onKeys(keys, password)` receives the result.
 * Keys are kept only in the page's React state — never in browser storage — and
 * are saved to the server only if a signed-in user presses "Save to key vault".
 */
export default function KeyPairCard({ title = "Generate a key pair", generate, keys, onKeys, filePrefix, children, n = 1 }) {
  const { user } = useAuth();
  const [password, setPassword] = useState("");
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);
  const [saveName, setSaveName] = useState(`${filePrefix} key ${today()}`);
  const [saved, setSaved] = useState(false);
  const [saveError, setSaveError] = useState(null);

  async function run() {
    setLoading(true);
    setError(null);
    setSaved(false);
    setSaveError(null);
    try {
      onKeys(await generate(password), password);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  async function saveToVault(event) {
    event.preventDefault();
    setSaveError(null);
    try {
      await vaultApi.save({ name: saveName, publicPem: keys.public_pem, privatePem: keys.private_pem, pemPassword: password });
      setSaved(true);
    } catch (err) {
      setSaveError(err.message);
    }
  }

  return (
    <Stage n={n} label={title.replace(/^\d+\.\s*/, "")} className="stage-keys">
      <div className="form">
        {children}
        <PasswordInput label="Key password (optional)" value={password} onChange={setPassword}
                       help="Encrypts the private key PEM. Leave empty for an unprotected key." />
        <div className="form-actions">
          <button type="button" className="btn btn-primary" disabled={loading} onClick={run}>
            <KeyRound size={16} aria-hidden="true" /> Generate key pair
          </button>
        </div>
      </div>
      <ResultPanel error={error} loading={loading} />
      {keys && !loading && (
        <>
          <KeyAnatomy keys={keys} />
          <div className="pem-pair">
            <PemBox label="Public key — share it" pem={keys.public_pem} filename={`${filePrefix}-public.pem`} />
            <PemBox label="Private key — keep it secret" pem={keys.private_pem} filename={`${filePrefix}-private.pem`}
                    isPrivate />
          </div>
          {user ? (
            <form className="vault-save" onSubmit={saveToVault}>
              <label className="field">
                <span className="field-label">Save to your key vault as</span>
                <input type="text" value={saveName} maxLength={60} onChange={(e) => setSaveName(e.target.value)}
                       aria-label="Vault key name" />
              </label>
              <div className="form-actions">
                <button type="submit" className="btn btn-sm" disabled={saved || !saveName.trim()}>
                  <Vault size={14} aria-hidden="true" /> Save to key vault
                </button>
                {saved && (
                  <span className="success-line" role="status">
                    Saved (private key encrypted). <Link to="/crypto/vault">Open the vault</Link>
                  </span>
                )}
              </div>
              <ResultPanel error={saveError} />
            </form>
          ) : (
            <p className="field-help">
              <Link to="/login">Sign in</Link> to save key pairs to your encrypted key vault.
            </p>
          )}
        </>
      )}
    </Stage>
  );
}
