import { useCallback, useEffect, useState } from "react";
import { Download, Eye, Lock, Plus, Trash2, Unlock } from "lucide-react";
import { Flow, Instrument, Stage } from "../../components/Instrument.jsx";
import CopyButton from "../../components/CopyButton.jsx";
import PasswordInput from "../../components/PasswordInput.jsx";
import PemBox from "../../components/PemBox.jsx";
import ResultPanel from "../../components/ResultPanel.jsx";
import SecurityNote from "../../components/SecurityNote.jsx";
import ToolHeader from "../../components/ToolHeader.jsx";
import { useAuth } from "../../auth/AuthContext.jsx";
import { vaultApi } from "../../services/api.js";
import { saveText } from "../../utils/download.js";

const NOTE =
  "Private keys are encrypted with AES-256-GCM under the server's master key before they are stored, and " +
  "only ever shown again after you re-enter your account password. The list never includes them.";

/** "a1b2c3d4…" → "a1b2 c3d4 e5f6 …" (first 32 hex characters) */
const shortFingerprint = (hex) => hex.slice(0, 32).match(/.{4}/g).join(" ") + " …";

/** The key's real fingerprint drawn as a 4×8 print — two keys never look alike. */
function FingerprintArt({ hex }) {
  return (
    <span className="fp-art" aria-hidden="true">
      {[...hex.slice(0, 32)].map((ch, i) => <span key={i} style={{ "--v": parseInt(ch, 16) / 15 }} />)}
    </span>
  );
}

function AddKeyForm({ onSaved }) {
  const [name, setName] = useState("");
  const [publicPem, setPublicPem] = useState("");
  const [privatePem, setPrivatePem] = useState("");
  const [pemPassword, setPemPassword] = useState("");
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  async function save(event) {
    event.preventDefault();
    setLoading(true);
    setError(null);
    try {
      await vaultApi.save({ name, publicPem, privatePem, pemPassword });
      setName("");
      setPublicPem("");
      setPrivatePem("");
      setPemPassword("");
      onSaved();
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <Stage n={1} label="Deposit a key">
      <form className="form" onSubmit={save}>
        <label className="field">
          <span className="field-label">Name</span>
          <input type="text" value={name} onChange={(e) => setName(e.target.value)} maxLength={60}
                 placeholder="e.g. Lab 11 signing key" aria-label="Key name" />
        </label>
        <label className="field">
          <span className="field-label">Public key (PEM)</span>
          <textarea value={publicPem} onChange={(e) => setPublicPem(e.target.value)} rows={4} className="pem"
                    spellCheck={false} placeholder="-----BEGIN PUBLIC KEY-----" aria-label="Public key PEM" />
        </label>
        <label className="field">
          <span className="field-label">Private key (PEM, optional — stored encrypted)</span>
          <textarea value={privatePem} onChange={(e) => setPrivatePem(e.target.value)} rows={4} className="pem"
                    spellCheck={false} placeholder="-----BEGIN PRIVATE KEY-----" aria-label="Private key PEM" />
        </label>
        {privatePem.includes("ENCRYPTED") && (
          <PasswordInput label="PEM password" value={pemPassword} onChange={setPemPassword}
                         help="Only used to check that the private key matches; never stored." />
        )}
        <div className="form-actions">
          <button type="submit" className="btn btn-primary" disabled={loading || !name.trim() || !publicPem.trim()}>
            <Plus size={16} aria-hidden="true" /> Save to vault
          </button>
        </div>
      </form>
      <ResultPanel error={error} loading={loading} />
    </Stage>
  );
}

function VaultEntry({ entry, onDeleted }) {
  const [revealing, setRevealing] = useState(false);
  const [accountPassword, setAccountPassword] = useState("");
  const [privatePem, setPrivatePem] = useState(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  async function reveal(event) {
    event.preventDefault();
    setLoading(true);
    setError(null);
    try {
      setPrivatePem((await vaultApi.exportPrivate(entry.id, accountPassword)).private_pem);
      setAccountPassword("");
      setRevealing(false);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  async function remove() {
    setLoading(true);
    setError(null);
    try {
      await vaultApi.remove(entry.id);
      onDeleted();
    } catch (err) {
      setError(err.message);
      setLoading(false);
    }
  }

  const fileBase = entry.name.replace(/[^\w.-]+/g, "_") || "key";
  return (
    <li className="vault-entry">
      <div className="vault-entry-head">
        <FingerprintArt hex={entry.fingerprint} />
        <div className="vault-entry-title">
          <h3>{entry.name}</h3>
          <p className="muted small">
            <span className="badge">{entry.algorithm}</span> · fingerprint <code>{shortFingerprint(entry.fingerprint)}</code>
            {" "}· saved {new Date(entry.created_at).toLocaleString()}
          </p>
        </div>
        <span className={`tag ${entry.has_private_key ? "tag-secure" : "tag-neutral"}`}>
          {entry.has_private_key ? <><Lock size={12} aria-hidden="true" /> Private key stored (encrypted)</> : "Public key only"}
        </span>
      </div>
      <div className="form-actions">
        <CopyButton text={entry.public_pem} label="Copy public key" />
        <button type="button" className="btn btn-ghost btn-sm" onClick={() => saveText(entry.public_pem, `${fileBase}-public.pem`)}>
          <Download size={14} aria-hidden="true" /> Public .pem
        </button>
        {entry.has_private_key && !privatePem && (
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => setRevealing(!revealing)}>
            <Eye size={14} aria-hidden="true" /> Reveal private key
          </button>
        )}
        {!confirmDelete ? (
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => setConfirmDelete(true)}>
            <Trash2 size={14} aria-hidden="true" /> Delete
          </button>
        ) : (
          <>
            <button type="button" className="btn btn-danger btn-sm" disabled={loading} onClick={remove}>
              <Trash2 size={14} aria-hidden="true" /> Confirm delete
            </button>
            <button type="button" className="btn btn-ghost btn-sm" onClick={() => setConfirmDelete(false)}>Cancel</button>
          </>
        )}
      </div>
      {revealing && (
        <form className="form reveal-form" onSubmit={reveal}>
          <PasswordInput label="Your account password" value={accountPassword} onChange={setAccountPassword}
                         help="Required again before a private key is shown." />
          <div className="form-actions">
            <button type="submit" className="btn btn-primary btn-sm" disabled={loading || !accountPassword}>
              <Unlock size={14} aria-hidden="true" /> Reveal
            </button>
          </div>
        </form>
      )}
      <ResultPanel error={error} />
      {privatePem && (
        <>
          <PemBox label="Private key" pem={privatePem} filename={`${fileBase}-private.pem`} isPrivate />
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => setPrivatePem(null)}>Hide private key</button>
        </>
      )}
    </li>
  );
}

export default function KeyVault() {
  const { user } = useAuth();
  const [entries, setEntries] = useState(null);
  const [error, setError] = useState(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      setEntries(await vaultApi.list());
    } catch (err) {
      setError(err.message);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  return (
    <div className="page">
      <ToolHeader title="Key vault" lab={11} secure
                  intro={`Key pairs saved to ${user?.username ?? "your"}'s account. Generating keys never stores them — only what you save here.`} />
      <ResultPanel error={error} />
      <Instrument>
        <AddKeyForm onSaved={load} />

        <Stage n={2} label="Sealing">
          <Flow lit label="How a key is stored" nodes={[
            { k: "Public key", v: "Stored as is", note: "anyone may see it" },
            { k: "Private key", v: "AES-256-GCM", note: "under the server's master key" },
            { k: "Database", v: "Ciphertext only", note: "the list never includes it" },
            { k: "Reveal", v: "Password again", note: "your account password, every time" },
          ]} />
          <SecurityNote level="secure" note={NOTE} />
        </Stage>

        <Stage n={3} label={`Your keys${entries ? ` (${entries.length})` : ""}`} className="stage-output">
          {entries === null && !error && <p className="muted">Loading…</p>}
          {entries?.length === 0 && (
            <div className="vault-empty">
              <span className="forthcoming-word" aria-hidden="true">Empty<span className="acc">.</span></span>
              <p className="muted">
                Your vault is empty. Generate a key pair on the RSA or Signatures page and press "Save to key vault",
                or paste one above.
              </p>
            </div>
          )}
          {entries?.length > 0 && (
            <ul className="vault-list" data-testid="vault-list">
              {entries.map((entry) => <VaultEntry key={entry.id} entry={entry} onDeleted={load} />)}
            </ul>
          )}
        </Stage>
      </Instrument>
    </div>
  );
}
