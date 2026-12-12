import { useState } from "react";
import { FileUp, Fingerprint, Hash, KeySquare as KeyIcon, Shuffle, Table2 } from "lucide-react";
import Card from "../../components/Card.jsx";
import ModeToggle from "../../components/ModeToggle.jsx";
import ResultPanel from "../../components/ResultPanel.jsx";
import SecurityNote from "../../components/SecurityNote.jsx";
import ToolHeader from "../../components/ToolHeader.jsx";
import VerdictBadge from "../../components/VerdictBadge.jsx";
import { cryptoApi, MAX_UPLOAD_MB } from "../../services/api.js";
import { formatBytes } from "../../utils/download.js";

const ALGORITHMS = [
  { value: "md5", label: "MD5" },
  { value: "sha1", label: "SHA-1" },
  { value: "sha256", label: "SHA-256" },
  { value: "sha512", label: "SHA-512" },
  { value: "sha3_256", label: "SHA3-256" },
  { value: "blake2b", label: "BLAKE2b" },
];

const TABS = [
  { value: "text", label: "Text", icon: Hash },
  { value: "file", label: "File", icon: FileUp },
  { value: "avalanche", label: "Avalanche", icon: Shuffle },
  { value: "hmac", label: "HMAC", icon: KeyIcon },
];

function AlgorithmSelect({ value, onChange }) {
  return (
    <label className="field">
      <span className="field-label">Algorithm</span>
      <select value={value} onChange={(e) => onChange(e.target.value)} aria-label="Algorithm">
        {ALGORITHMS.map((a) => <option key={a.value} value={a.value}>{a.label}</option>)}
      </select>
    </label>
  );
}

function HashResult({ result }) {
  if (!result) return null;
  return (
    <>
      <ResultPanel label={`${result.name} · ${result.bits}-bit digest · ${formatBytes(result.size)} hashed`}
                   value={result.hash} />
      <SecurityNote note={result.security_note} level={result.broken ? "educational" : "secure"} />
    </>
  );
}

function TextHash() {
  const [text, setText] = useState("Hello");
  const [algorithm, setAlgorithm] = useState("sha256");
  const [result, setResult] = useState(null);
  const [all, setAll] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  async function go(task) {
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

  const hashOne = () => go(async () => setResult(await cryptoApi.hash(text, algorithm)));
  const hashAll = () => go(async () => setAll(await Promise.all(ALGORITHMS.map((a) => cryptoApi.hash(text, a.value)))));

  return (
    <>
      <Card>
        <form className="form" onSubmit={(e) => { e.preventDefault(); hashOne(); }}>
          <label className="field">
            <span className="field-label">Text</span>
            <textarea value={text} onChange={(e) => setText(e.target.value)} rows={3} aria-label="Text to hash" />
          </label>
          <AlgorithmSelect value={algorithm} onChange={setAlgorithm} />
          <div className="form-actions">
            <button type="submit" className="btn btn-primary" disabled={loading}>
              <Fingerprint size={16} aria-hidden="true" /> Hash
            </button>
            <button type="button" className="btn" disabled={loading} onClick={hashAll}>
              <Table2 size={16} aria-hidden="true" /> Compare all six
            </button>
          </div>
        </form>
      </Card>
      <ResultPanel error={error} loading={loading} />
      {!loading && <HashResult result={result} />}
      {all && !loading && (
        <Card title="The same text through every algorithm">
          <div className="table-wrap">
            <table className="data-table">
              <thead><tr><th>Algorithm</th><th>Bits</th><th>Status</th><th>Digest</th></tr></thead>
              <tbody>
                {all.map((r) => (
                  <tr key={r.algorithm}>
                    <td>{r.name}</td>
                    <td className="num">{r.bits}</td>
                    <td><span className={`tag ${r.broken ? "tag-educational" : "tag-secure"}`}>{r.broken ? "Broken" : "Secure"}</span></td>
                    <td className="mono break">{r.hash}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </>
  );
}

function FileHash() {
  const [file, setFile] = useState(null);
  const [algorithm, setAlgorithm] = useState("sha256");
  const [expected, setExpected] = useState("");
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  async function run(e) {
    e.preventDefault();
    if (!file) return;
    setLoading(true);
    setError(null);
    try {
      setResult(await cryptoApi.hashFile(file, algorithm));
    } catch (err) {
      setResult(null);
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  const wanted = expected.trim().toLowerCase();
  return (
    <>
      <Card>
        <form className="form" onSubmit={run}>
          <label className="field">
            <span className="field-label">File (up to {MAX_UPLOAD_MB} MB — hashed in memory, never saved)</span>
            <input type="file" onChange={(e) => { setFile(e.target.files[0] ?? null); setResult(null); }}
                   aria-label="File to hash" />
          </label>
          <AlgorithmSelect value={algorithm} onChange={setAlgorithm} />
          <label className="field">
            <span className="field-label">Expected hash (optional — e.g. from a download page)</span>
            <input type="text" value={expected} onChange={(e) => setExpected(e.target.value)} spellCheck={false}
                   className="mono" aria-label="Expected hash" />
          </label>
          <div className="form-actions">
            <button type="submit" className="btn btn-primary" disabled={!file || loading}>
              <Fingerprint size={16} aria-hidden="true" /> Hash file
            </button>
          </div>
        </form>
      </Card>
      <ResultPanel error={error} loading={loading} />
      {!loading && <HashResult result={result} />}
      {result && !loading && wanted && (
        <VerdictBadge valid={result.hash === wanted} validText="MATCH" invalidText="NO MATCH"
                      detail={result.hash === wanted
                        ? "The file is exactly the one that was published."
                        : "The file differs from the published one — it may be corrupted or tampered with."} />
      )}
    </>
  );
}

/** 256 cells, one per SHA-256 output bit; changed bits are filled. */
function BitGrid({ diffBits }) {
  return (
    <figure className="bit-grid-figure">
      <div className="bit-grid" role="img" aria-label={`${diffBits.split("1").length - 1} of 256 bits changed`}>
        {[...diffBits].map((bit, i) => (
          <span key={i} className={`bit ${bit === "1" ? "changed" : ""}`}
                title={`Bit ${i}: ${bit === "1" ? "changed" : "same"}`} />
        ))}
      </div>
      <figcaption className="legend">
        <span><span className="swatch changed" /> changed bit</span>
        <span><span className="swatch" /> same bit</span>
      </figcaption>
    </figure>
  );
}

function Avalanche() {
  const [a, setA] = useState("Hello");
  const [b, setB] = useState("hello");
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  async function run(e) {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      setResult(await cryptoApi.avalanche(a, b));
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
          <div className="two-col">
            <label className="field">
              <span className="field-label">Input A</span>
              <input type="text" value={a} onChange={(e) => setA(e.target.value)} aria-label="Input A" />
            </label>
            <label className="field">
              <span className="field-label">Input B</span>
              <input type="text" value={b} onChange={(e) => setB(e.target.value)} aria-label="Input B" />
            </label>
          </div>
          <div className="form-actions">
            <button type="submit" className="btn btn-primary" disabled={loading}>
              <Shuffle size={16} aria-hidden="true" /> Compare SHA-256 hashes
            </button>
          </div>
        </form>
      </Card>
      <ResultPanel error={error} loading={loading} />
      {result && !loading && (
        <Card title="Avalanche effect">
          <div className="avalanche-summary">
            <div>
              <span className="muted small">Output bits changed</span>
              <strong className="figure" data-testid="avalanche-percent">{result.percent}%</strong>
              <span className="muted small">{result.differing_bits} of {result.total_bits}</span>
            </div>
            {result.input_differing_bits !== null && (
              <div>
                <span className="muted small">Input bits changed</span>
                <strong className="figure">{result.input_differing_bits}</strong>
              </div>
            )}
          </div>
          <dl className="kv">
            <div className="kv-row"><dt>SHA-256(A)</dt><dd><code className="break">{result.hash_a}</code></dd></div>
            <div className="kv-row"><dt>SHA-256(B)</dt><dd><code className="break">{result.hash_b}</code></dd></div>
          </dl>
          <BitGrid diffBits={result.diff_bits} />
          <p className="muted">{result.note}</p>
        </Card>
      )}
    </>
  );
}

function Hmac() {
  const [message, setMessage] = useState("Transfer 100 PKR to Ali");
  const [key, setKey] = useState("");
  const [mac, setMac] = useState("");
  const [checkMessage, setCheckMessage] = useState("");
  const [valid, setValid] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  async function go(task) {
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

  const create = () => go(async () => {
    const result = await cryptoApi.hmacCreate(message, key);
    setMac(result.mac);
    setCheckMessage(message);
    setValid(null);
  });
  const verify = (msg = checkMessage) => go(async () => setValid((await cryptoApi.hmacVerify(msg, key, mac)).valid));

  return (
    <>
      <Card title="Create an HMAC-SHA256 tag">
        <form className="form" onSubmit={(e) => { e.preventDefault(); create(); }}>
          <label className="field">
            <span className="field-label">Message</span>
            <textarea value={message} onChange={(e) => setMessage(e.target.value)} rows={2} aria-label="Message" />
          </label>
          <label className="field">
            <span className="field-label">Shared secret key</span>
            <input type="password" value={key} onChange={(e) => setKey(e.target.value)} autoComplete="off"
                   aria-label="Shared secret key" />
          </label>
          <div className="form-actions">
            <button type="submit" className="btn btn-primary" disabled={loading || !key}>Create tag</button>
          </div>
        </form>
      </Card>
      <ResultPanel error={error} loading={loading} />
      {mac && (
        <Card title="Verify the tag">
          <p className="muted">Change the message (or the key) and verify again: any change gives a different tag.</p>
          <ResultPanel label="HMAC-SHA256 tag" value={mac} testId="mac" />
          <label className="field">
            <span className="field-label">Message received</span>
            <textarea value={checkMessage} onChange={(e) => { setCheckMessage(e.target.value); setValid(null); }}
                      rows={2} aria-label="Message received" />
          </label>
          <div className="form-actions">
            <button type="button" className="btn btn-primary" disabled={loading} onClick={() => verify()}>Verify</button>
          </div>
          <VerdictBadge valid={valid}
                        detail={valid ? "Message and key match the tag." : "The message or key does not match the tag."} />
        </Card>
      )}
    </>
  );
}

export default function Hashing() {
  const [tab, setTab] = useState("text");
  return (
    <div className="page">
      <ToolHeader title="Hashing & HMAC" lab={4} secure
                  intro="A hash turns any data into a short fixed-size fingerprint. Same input → same hash; any change → a completely different hash; and there is no way back." />
      <ModeToggle value={tab} onChange={setTab} options={TABS} label="Tool" />
      {tab === "text" && <TextHash />}
      {tab === "file" && <FileHash />}
      {tab === "avalanche" && <Avalanche />}
      {tab === "hmac" && <Hmac />}
    </div>
  );
}
