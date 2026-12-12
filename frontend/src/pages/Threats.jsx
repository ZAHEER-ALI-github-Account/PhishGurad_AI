import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { BookOpen, ClipboardCheck, RotateCcw, Search, ShieldAlert, ShieldCheck, ShieldX } from "lucide-react";
import Card from "../components/Card.jsx";
import ModeToggle from "../components/ModeToggle.jsx";
import ResultPanel from "../components/ResultPanel.jsx";
import ToolHeader from "../components/ToolHeader.jsx";
import { threatsApi } from "../services/api.js";

const BACK = { to: "/digital", label: "Digital Security" };
const TABS = [
  { value: "library", label: "Threat library", icon: BookOpen },
  { value: "checklist", label: "Vulnerability checklist", icon: ClipboardCheck },
];
const YES_NO = [{ value: "yes", label: "Yes" }, { value: "no", label: "No" }];
// Where each lab's feature lives in the app.
const LAB_PATHS = {
  1: "/", 2: "/digital/threats", 3: "/digital/password", 4: "/crypto", 5: "/crypto/caesar", 6: "/crypto/playfair",
  7: "/network", 8: "/network", 9: "/scanner", 10: "/email-url", 11: "/crypto/signatures", 12: "/digital/stego", 13: "/risk",
};
// Risk level → status colour, icon and label (never colour alone).
const RISK = {
  Low: { level: "good", Icon: ShieldCheck },
  Medium: { level: "warning", Icon: ShieldAlert },
  High: { level: "critical", Icon: ShieldX },
};
const labLabel = (n) => `Lab ${String(n).padStart(2, "0")}`;

function ThreatLibrary() {
  const [threats, setThreats] = useState(null);
  const [error, setError] = useState(null);
  const [query, setQuery] = useState("");
  const [category, setCategory] = useState("All");

  useEffect(() => {
    const controller = new AbortController();
    threatsApi.list({ signal: controller.signal }).then(setThreats).catch((err) => {
      if (err.name !== "AbortError") setError(err.message);
    });
    return () => controller.abort();
  }, []);

  const categories = useMemo(() => ["All", ...new Set((threats ?? []).map((t) => t.category))], [threats]);
  const shown = (threats ?? []).filter((t) => {
    const text = `${t.name} ${t.description} ${t.example}`.toLowerCase();
    return (category === "All" || t.category === category) && text.includes(query.trim().toLowerCase());
  });

  return (
    <>
      <Card>
        <div className="form">
          <label className="field">
            <span className="field-label">Search threats</span>
            <div className="inline-controls">
              <Search size={16} aria-hidden="true" className="muted" />
              <input type="text" value={query} onChange={(e) => setQuery(e.target.value)}
                     placeholder="e.g. password, email, Wi-Fi" aria-label="Search threats" />
            </div>
          </label>
          <ModeToggle value={category} onChange={setCategory} label="Category"
                      options={categories.map((c) => ({ value: c, label: c }))} />
        </div>
      </Card>
      <ResultPanel error={error} />
      {threats === null && !error && <p className="muted">Loading the threat library…</p>}
      {threats && (
        <p className="muted small">{shown.length} of {threats.length} threats shown.</p>
      )}
      <div className="threat-grid" data-testid="threat-list">
        {shown.map((threat) => (
          <article key={threat.id} className="threat-card">
            <header>
              <h3>{threat.name}</h3>
              <span className="tag tag-neutral">{threat.category}</span>
            </header>
            <p>{threat.description}</p>
            <blockquote className="threat-example"><strong>Example:</strong> {threat.example}</blockquote>
            <h4>How to prevent it</h4>
            <ul className="plain-list">{threat.prevention.map((p) => <li key={p}>{p}</li>)}</ul>
            <Link to={LAB_PATHS[threat.related_lab] ?? "/"} className="text-link small">
              Related: {labLabel(threat.related_lab)} →
            </Link>
          </article>
        ))}
      </div>
    </>
  );
}

function Checklist() {
  const [questions, setQuestions] = useState(null);
  const [answers, setAnswers] = useState({});
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    threatsApi.questions({ signal: controller.signal }).then(setQuestions).catch((err) => {
      if (err.name !== "AbortError") setError(err.message);
    });
    return () => controller.abort();
  }, []);

  const answered = Object.keys(answers).length;
  const total = questions?.length ?? 15;

  async function submit(event) {
    event.preventDefault();
    setLoading(true);
    setError(null);
    try {
      const body = Object.fromEntries(Object.entries(answers).map(([id, value]) => [id, value === "yes"]));
      setResult(await threatsApi.score(body));
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  const risk = result && RISK[result.risk_level];
  return (
    <>
      <Card>
        <form className="form" onSubmit={submit}>
          <p className="muted">
            Answer honestly for your own devices and accounts. "Yes" is always the secure answer; questions are
            weighted by how much damage the gap allows.
          </p>
          <ol className="checklist" data-testid="checklist">
            {(questions ?? []).map((q) => (
              <li key={q.id} className="checklist-row">
                <span className="checklist-question">
                  {q.question}
                  {q.weight === 3 && <span className="tag tag-educational">critical</span>}
                </span>
                <ModeToggle value={answers[q.id] ?? null} label={q.question} options={YES_NO}
                            onChange={(value) => setAnswers({ ...answers, [q.id]: value })} />
              </li>
            ))}
          </ol>
          <div className="form-actions">
            <button type="submit" className="btn btn-primary" disabled={loading || answered < total}>
              <ClipboardCheck size={16} aria-hidden="true" /> Score my answers
            </button>
            <span className="muted small">{answered} of {total} answered</span>
            {answered > 0 && (
              <button type="button" className="btn btn-ghost btn-sm" onClick={() => { setAnswers({}); setResult(null); }}>
                <RotateCcw size={14} aria-hidden="true" /> Reset
              </button>
            )}
          </div>
        </form>
      </Card>
      <ResultPanel error={error} loading={loading} />
      {result && !loading && (
        <Card title="Your result">
          <div className={`risk-result risk-${risk.level}`} data-testid="risk-result">
            <risk.Icon size={34} aria-hidden="true" />
            <div>
              <strong>{result.risk_level} risk</strong>
              <span>Score {result.score} / 100 · {result.secure_count} of {result.total} secure</span>
            </div>
          </div>
          <div className="strength-segments wide" aria-hidden="true">
            {[0, 1, 2, 3, 4].map((i) => (
              <span key={i} className={i < Math.ceil(result.score / 20) ? `filled ${risk.level}` : ""} />
            ))}
          </div>
          <p>{result.summary}</p>
          {result.vulnerabilities.length > 0 && (
            <>
              <h4>What to fix, most important first</h4>
              <ol className="advice-list">
                {result.vulnerabilities.map((v) => (
                  <li key={v.id}>
                    <span>{v.advice}</span>
                    <Link to={LAB_PATHS[v.lab] ?? "/"} className="text-link small">{labLabel(v.lab)} →</Link>
                  </li>
                ))}
              </ol>
            </>
          )}
        </Card>
      )}
    </>
  );
}

export default function Threats() {
  const [tab, setTab] = useState("library");
  return (
    <div className="page">
      <ToolHeader title="Threats & vulnerabilities" lab={2} secure back={BACK}
                  intro="A threat is anything that can cause harm; a vulnerability is a weakness it can use. Learn the common threats, then check your own weak spots." />
      <ModeToggle value={tab} onChange={setTab} options={TABS} label="Tool" />
      {tab === "library" ? <ThreatLibrary /> : <Checklist />}
    </div>
  );
}
