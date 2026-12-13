import { useEffect, useState } from "react";
import { Check, Dices, Gauge, Hash, ShieldAlert, ShieldCheck, Timer, X } from "lucide-react";
import { Flow, Instrument, Stage } from "../components/Instrument.jsx";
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

/** Entropy on a 0–128-bit ruler: raw entropy, and what is left after common patterns are discounted. */
function EntropyScale({ raw, effective }) {
  const pct = (bits) => `${Math.min(bits, 128) / 1.28}%`;
  return (
    <figure className="entropy-scale-fig">
      <div className="es-track" role="img" aria-label={`Entropy ${raw} bits; ${effective} bits after patterns`}>
        <span className="es-raw" style={{ width: pct(raw) }} />
        <span className="es-eff" style={{ width: pct(effective) }} />
        {[0, 32, 64, 96, 128].map((t) => <span key={t} className="es-tick" style={{ left: `${t / 1.28}%` }}><i>{t}</i></span>)}
      </div>
      <figcaption className="legend">
        <span><span className="swatch es-swatch-eff" /> after patterns: {effective} bits</span>
        <span><span className="swatch es-swatch-raw" /> raw entropy: {raw} bits</span>
        <span>each extra bit doubles the guesses</span>
      </figcaption>
    </figure>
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
    <Instrument>
      <Stage n={1} label="Input">
        <form className="form" onSubmit={(e) => { e.preventDefault(); run(); }}>
          <PasswordInput label="Password to test" value={password} onChange={setPassword}
                         help="Checked on your own PhishGuard server; it is never stored or logged." />
          <div className="form-actions">
            <button type="submit" className="btn btn-primary" disabled={loading || !password}>
              <Gauge size={16} aria-hidden="true" /> Analyse
            </button>
          </div>
        </form>
      </Stage>
      <Stage n={2} label="Entropy">
        <ResultPanel error={error} loading={loading} />
        {result && !loading ? (
          <>
            <Flow lit label="Strength calculation" nodes={[
              { k: "Length", v: result.length, note: "characters" },
              { k: "Pool", v: result.pool_size, note: "possible characters" },
              { k: "Entropy", v: `${result.entropy_bits} bits`, note: "length × log₂(pool)" },
              { k: "After patterns", v: `${result.effective_bits} bits`, note: "common words, sequences, repeats", tone: result.score < 2 ? "alarm" : "" },
            ]} />
            <EntropyScale raw={result.entropy_bits} effective={result.effective_bits} />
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
          </>
        ) : (
          !loading && !error && <p className="stage-empty">Analyse a password to see how many guesses it would take.</p>
        )}
      </Stage>
      {result && !loading && (
        <Stage n={3} label="Verdict" className="stage-output">
          <div className="crack-hero">
            <span className="kicker">Crack time at 10¹⁰ guesses/s</span>
            <strong data-testid="crack-time">{result.crack_time}</strong>
          </div>
          <StrengthMeter score={result.score} label={result.label} />
          <dl className="fact-row">
            <div><dt>Entropy</dt><dd>{result.entropy_bits} bits</dd></div>
            <div><dt>After patterns</dt><dd>{result.effective_bits} bits</dd></div>
            <div><dt>Length</dt><dd>{result.length}</dd></div>
            <div><dt>Pool</dt><dd>{result.pool_size}</dd></div>
          </dl>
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
        </Stage>
      )}
    </Instrument>
  );
}

function HashDemo() {
  const [password, setPassword] = useState("");
  const [result, setResult] = useState(null);
  const { error, loading, act } = useAction();

  const slowest = result ? Math.max(...result.rows.map((r) => r.ms)) : 1;
  const fastest = result ? Math.min(...result.rows.map((r) => r.ms)) : 1;
  const logPct = (ms) => {
    const lo = Math.log10(Math.max(fastest, 1e-4)) - 0.3;
    const hi = Math.log10(slowest);
    return `${Math.max(3, ((Math.log10(Math.max(ms, 1e-4)) - lo) / (hi - lo)) * 100)}%`;
  };
  const time = (ms) => (ms < 1 ? `${(ms * 1000).toFixed(0)} µs` : `${ms.toFixed(0)} ms`);

  return (
    <Instrument>
      <Stage n={1} label="Input">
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
      </Stage>
      <Stage n={2} label="Cost per guess">
        <ResultPanel error={error} loading={loading} />
        {result && !loading ? (
          <>
            <ul className="cost-ladder" aria-label="Time per hash, log scale">
              {result.rows.map((row) => (
                <li key={row.algorithm} className={row.salted && row.ms > 10 ? "slow" : ""}>
                  <span className="cl-name">{row.name}</span>
                  <span className="cl-track"><span className="cl-bar" style={{ width: logPct(row.ms) }} /></span>
                  <span className="cl-time num">{time(row.ms)}</span>
                </li>
              ))}
            </ul>
            <p className="muted small">
              <Timer size={14} aria-hidden="true" /> An attacker guessing passwords pays the same time per guess: microseconds
              for MD5 and SHA-256, hundreds of milliseconds (and 64 MiB of memory for Argon2id) for the slow hashes. Log scale.
            </p>
          </>
        ) : (
          !loading && !error && <p className="stage-empty">Hash a password to time all five methods on this server.</p>
        )}
      </Stage>
      {result && !loading && (
        <Stage n={3} label="Five ways to store it" className="stage-output">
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
                    <td className="num">{time(row.ms)}</td>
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
        </Stage>
      )}
    </Instrument>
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
    <Instrument>
      <Stage n={1} label="Recipe">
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
      </Stage>
      <Stage n={2} label="secrets">
        <Flow lit={Boolean(result)} label="Generator pipeline" nodes={mode === "password" ? [
          { k: "Length", v: length, note: "characters" },
          { k: "Pool", v: Object.values(classes).filter(Boolean).length + " classes", note: Object.keys(classes).filter((c) => classes[c]).map((c) => CLASS_LABELS[c]).join(", ") || "none chosen" },
          { k: "secrets", v: "CSPRNG", note: "Python's secure generator" },
          { k: "Entropy", v: result ? `${result.entropy_bits} bits` : null, note: "from the server" },
        ] : [
          { k: "Words", v: words, note: "picked at random" },
          { k: "Separator", v: separator === " " ? "space" : separator || "none", note: "between words" },
          { k: "secrets", v: "CSPRNG", note: "Python's secure generator" },
          { k: "Entropy", v: result ? `${result.entropy_bits} bits` : null, note: "from the server" },
        ]} />
      </Stage>
      <Stage n={3} label="Output" className="stage-output">
        {!result && !error && !loading && <p className="stage-empty">Generate to get a password you can use.</p>}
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
      </Stage>
    </Instrument>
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
