import { useEffect, useState } from "react";
import { Check, Dices, Gauge, Hash, ShieldAlert, ShieldCheck, Timer, X } from "lucide-react";
import Card from "../components/Card.jsx";
import ModeToggle from "../components/ModeToggle.jsx";
import PasswordInput from "../components/PasswordInput.jsx";
import ResultPanel from "../components/ResultPanel.jsx";
import ToolHeader from "../components/ToolHeader.jsx";
import { passwordApi } from "../services/api.js";

const TABS = [
  { value: "analyze", label: "Strength analyzer", icon: Gauge },
  { value: "hash", label: "Hashing demo", icon: Hash },
  { value: "generate", label: "Generator", icon: Dices },
];
// Status colours carry severity; every level also has an icon and a text label.
const LEVELS = ["critical", "serious", "warning", "good", "good"];
const CLASS_LABELS = { lowercase: "a–z", uppercase: "A–Z", digits: "0–9", symbols: "symbols", other: "other" };
const BACK = { to: "/digital", label: "Digital Security" };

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

/** Five segments filled up to the score, coloured by severity, with icon + label. */
function StrengthMeter({ score, label }) {
  const level = LEVELS[score];
  const Icon = score >= 3 ? ShieldCheck : ShieldAlert;
  return (
    <div className={`strength strength-${level}`} data-testid="strength">
      <div className="strength-segments" role="meter" aria-valuemin={0} aria-valuemax={4} aria-valuenow={score}
           aria-label={`Strength: ${label}`}>
        {[0, 1, 2, 3, 4].map((i) => <span key={i} className={i <= score ? "filled" : ""} />)}
      </div>
      <span className="strength-label"><Icon size={18} aria-hidden="true" /> {label} ({score}/4)</span>
    </div>
  );
}

function Analyzer({ initial }) {
  const [password, setPassword] = useState(initial ?? "");
  const [result, setResult] = useState(null);
  const { error, loading, act } = useAction();

  const run = (value = password) => act(async () => setResult(await passwordApi.analyze(value)));

  // Arriving from the generator's "Check strength": analyse straight away.
  useEffect(() => {
    if (initial) run(initial);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <>
      <Card>
        <form className="form" onSubmit={(e) => { e.preventDefault(); run(); }}>
          <PasswordInput label="Password to test" value={password} onChange={setPassword}
                         help="Checked on your own PhishGuard server; it is never stored or logged." />
          <div className="form-actions">
            <button type="submit" className="btn btn-primary" disabled={loading || !password}>
              <Gauge size={16} aria-hidden="true" /> Analyse
            </button>
          </div>
        </form>
      </Card>
      <ResultPanel error={error} loading={loading} />
      {result && !loading && (
        <Card title="Result">
          <StrengthMeter score={result.score} label={result.label} />
          <dl className="fact-row">
            <div><dt>Crack time at 10¹⁰ guesses/s</dt><dd data-testid="crack-time">{result.crack_time}</dd></div>
            <div><dt>Entropy</dt><dd>{result.entropy_bits} bits</dd></div>
            <div><dt>After patterns</dt><dd>{result.effective_bits} bits</dd></div>
            <div><dt>Length</dt><dd>{result.length}</dd></div>
            <div><dt>Pool</dt><dd>{result.pool_size}</dd></div>
          </dl>
          <p className="formula small">
            entropy = length × log₂(pool) = {result.length} × log₂({result.pool_size}) = {result.entropy_bits} bits
          </p>
          <div className="chips class-chips">
            {Object.entries(result.classes).filter(([name, used]) => name !== "other" || used).map(([name, used]) => (
              <span key={name} className={`chip ${used ? "chip-yes" : "chip-no"}`}>
                {used ? <Check size={12} aria-hidden="true" /> : <X size={12} aria-hidden="true" />} {CLASS_LABELS[name]}
              </span>
            ))}
          </div>
          {result.common && (
            <p className="field-error"><ShieldAlert size={14} aria-hidden="true" /> On the list of the most common passwords.</p>
          )}
          {result.patterns.length > 0 && (
            <div className="sub-block">
              <h4>Patterns found</h4>
              <ul className="plain-list">{result.patterns.map((p) => <li key={p}>{p}</li>)}</ul>
            </div>
          )}
          <div className="sub-block">
            <h4>Suggestions</h4>
            <ul className="plain-list">{result.suggestions.map((s) => <li key={s}>{s}</li>)}</ul>
          </div>
        </Card>
      )}
    </>
  );
}

function HashDemo() {
  const [password, setPassword] = useState("");
  const [result, setResult] = useState(null);
  const { error, loading, act } = useAction();

  return (
    <>
      <Card>
        <form className="form" onSubmit={(e) => {
          e.preventDefault();
          act(async () => setResult(await passwordApi.hashDemo(password)));
        }}>
          <p className="muted">
            The same password is hashed twice with each method. Unsalted hashes repeat — one lookup table cracks
            everyone who uses that password. Salted hashes differ every time, and bcrypt and Argon2id are slow on purpose.
          </p>
          <PasswordInput label="Password to hash" value={password} onChange={setPassword} />
          <div className="form-actions">
            <button type="submit" className="btn btn-primary" disabled={loading || !password}>
              <Hash size={16} aria-hidden="true" /> Hash it twice
            </button>
            {loading && <span className="muted small">bcrypt and Argon2id take a moment — that is the point.</span>}
          </div>
        </form>
      </Card>
      <ResultPanel error={error} loading={loading} />
      {result && !loading && (
        <Card title="Five ways to store the same password">
          <div className="table-wrap">
            <table className="data-table hash-demo-table">
              <thead>
                <tr><th>Method</th><th className="num">Time</th><th>Salted</th><th>Same hash twice?</th><th>Hashes</th></tr>
              </thead>
              <tbody>
                {result.rows.map((row) => (
                  <tr key={row.algorithm}>
                    <td>
                      <strong>{row.name}</strong>
                      <span className="cell-note">{row.note}</span>
                    </td>
                    <td className="num">{row.ms < 1 ? `${(row.ms * 1000).toFixed(0)} µs` : `${row.ms.toFixed(0)} ms`}</td>
                    <td>{row.salted ? "Yes" : "No"}</td>
                    <td>
                      <span className={`tag ${row.same_both_times ? "tag-educational" : "tag-secure"}`}>
                        {row.same_both_times ? "Yes — identical" : "No — different"}
                      </span>
                    </td>
                    <td className="mono break hash-cell">
                      <span>{row.hash}</span>
                      <span className="muted">{row.second_hash}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {result.bcrypt_truncated && (
            <p className="field-help">bcrypt only uses the first 72 bytes of a password, so longer passwords were cut for bcrypt.</p>
          )}
          <p className="muted small">
            <Timer size={14} aria-hidden="true" /> An attacker guessing passwords pays the same time per guess: microseconds
            for MD5 and SHA-256, hundreds of milliseconds (and 64 MiB of memory for Argon2id) for the slow hashes.
          </p>
        </Card>
      )}
    </>
  );
}

function Generator({ onAnalyze }) {
  const [mode, setMode] = useState("password");
  const [length, setLength] = useState(16);
  const [classes, setClasses] = useState({ lowercase: true, uppercase: true, digits: true, symbols: true });
  const [words, setWords] = useState(7);
  const [separator, setSeparator] = useState("-");
  const [result, setResult] = useState(null);
  const { error, loading, act } = useAction();

  const generate = () => act(async () => setResult(await passwordApi.generate({ mode, length, words, separator, ...classes })));

  return (
    <>
      <Card>
        <div className="form">
          <ModeToggle value={mode} onChange={(m) => { setMode(m); setResult(null); }} label="Type"
                      options={[{ value: "password", label: "Random password" }, { value: "passphrase", label: "Passphrase" }]} />
          {mode === "password" ? (
            <>
              <div className="field">
                <span className="field-label">Length: {length}</span>
                <input type="range" min="8" max="64" value={length} onChange={(e) => setLength(Number(e.target.value))}
                       aria-label="Length" />
              </div>
              <div className="checkbox-row">
                {Object.keys(classes).map((name) => (
                  <label key={name} className="checkbox">
                    <input type="checkbox" checked={classes[name]}
                           onChange={(e) => setClasses({ ...classes, [name]: e.target.checked })} />
                    {CLASS_LABELS[name]}
                  </label>
                ))}
              </div>
            </>
          ) : (
            <>
              <div className="field">
                <span className="field-label">Words: {words}</span>
                <input type="range" min="4" max="12" value={words} onChange={(e) => setWords(Number(e.target.value))}
                       aria-label="Words" />
              </div>
              <label className="field">
                <span className="field-label">Separator</span>
                <select value={separator} onChange={(e) => setSeparator(e.target.value)} aria-label="Separator">
                  <option value="-">Hyphen (-)</option>
                  <option value=" ">Space</option>
                  <option value=".">Dot (.)</option>
                  <option value="_">Underscore (_)</option>
                  <option value="">None</option>
                </select>
              </label>
            </>
          )}
          <p className="field-help">Generated on the server with Python's <code>secrets</code> module (a cryptographically secure generator).</p>
          <div className="form-actions">
            <button type="button" className="btn btn-primary" disabled={loading} onClick={generate}>
              <Dices size={16} aria-hidden="true" /> Generate
            </button>
          </div>
        </div>
      </Card>
      <ResultPanel
        label={result ? `${result.entropy_bits} bits of entropy · ${result.detail}` : undefined}
        value={result?.password}
        error={error}
        loading={loading}
        testId="generated"
        actions={result && (
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => onAnalyze(result.password)}>
            <Gauge size={14} aria-hidden="true" /> Check strength
          </button>
        )}
      />
    </>
  );
}

export default function Password() {
  const [tab, setTab] = useState("analyze");
  const [toAnalyze, setToAnalyze] = useState("");
  return (
    <div className="page">
      <ToolHeader title="Password security" lab={3} secure back={BACK}
                  intro="How strong is a password, how should a server store it, and how do you make a good one?" />
      <ModeToggle value={tab} onChange={setTab} options={TABS} label="Tool" />
      {tab === "analyze" && <Analyzer key={toAnalyze} initial={toAnalyze} />}
      {tab === "hash" && <HashDemo />}
      {tab === "generate" && <Generator onAnalyze={(pw) => { setToAnalyze(pw); setTab("analyze"); }} />}
    </div>
  );
}
