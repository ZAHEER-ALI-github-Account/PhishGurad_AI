import { lazy, Suspense, useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { CircleCheck, CircleDashed, CircleX, RefreshCw } from "lucide-react";
import ResultPanel from "../components/ResultPanel.jsx";
import { SECTIONS } from "../sections.js";
import { dashboardApi } from "../services/api.js";
import useCountUp from "../utils/useCountUp.js";

// Both pieces load after the rest of the page: the chart, and the particle hero (canvas).
const ActivityChart = lazy(() => import("../components/ActivityChart.jsx"));
const ScoreField = lazy(() => import("../components/ScoreField.jsx"));

const PILLARS = [
  { pillar: "confidentiality", title: "Confidentiality", what: "Only authorised people can read data." },
  { pillar: "integrity", title: "Integrity", what: "Changes cannot go unnoticed." },
  { pillar: "availability", title: "Availability", what: "The system works when needed." },
];
const SECTION_PATH = Object.fromEntries(SECTIONS.map((s) => [s.label, s.path]));
const compact = new Intl.NumberFormat(undefined, { notation: "compact", maximumFractionDigits: 1 });
const grouped = new Intl.NumberFormat();
const formatValue = (value) => (value >= 10000 ? compact.format(value) : grouped.format(value));
const reducedMotion = () => window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;

/** Severity band for a 0–100 score: colour, label and word always travel together. */
export function scoreBand(score) {
  if (score >= 80) return { level: "good", label: "Good", color: "var(--acc)" };
  if (score >= 50) return { level: "warning", label: "Fair", color: "var(--amber)" };
  return { level: "critical", label: "At risk", color: "var(--alarm)" };
}

/** A status chip for a KPI tile, derived only from its own value. */
function tileChip({ key, value }) {
  if (value === null || value === undefined) return { label: "Coming soon" };
  if (key === "threats") return value > 0 ? { label: "Needs review", tone: "critical" } : { label: "All clear", tone: "good" };
  if (key === "risks") return value > 0 ? { label: "Open", tone: "warning" } : { label: "None open", tone: "good" };
  return value > 0 ? { label: "Active", tone: "info" } : { label: "No activity yet" };
}

function timeAgo(iso) {
  const seconds = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (seconds < 60) return "just now";
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} h ago`;
  return `${Math.floor(seconds / 86400)} d ago`;
}

const pad = (n) => String(n).padStart(2, "0");

/** The giant score: particle field when motion is allowed, the plain numeral otherwise (and for screen readers). */
function ScoreHero({ score }) {
  const band = scoreBand(score);
  const shown = useCountUp(score, 1100);
  const [fieldReady, setFieldReady] = useState(false);
  const onReady = useCallback(() => setFieldReady(true), []);
  const motion = typeof window !== "undefined" && !reducedMotion() && "IntersectionObserver" in window;

  return (
    <figure className={`score-hero score-${band.level}`} role="img" aria-label={`Security score ${score} out of 100: ${band.label}`}>
      <div className={`score-numeral ${fieldReady ? "has-field" : ""}`}>
        <span className="score-glyph">
          <span className="score-text" aria-hidden="true">{shown}</span>
          {motion && (
            <Suspense fallback={null}>
              <ScoreField score={score} color={band.color} onReady={onReady} />
            </Suspense>
          )}
        </span>
        <span className="score-of" aria-hidden="true">/100</span>
      </div>
      <span data-testid="score" className="sr-only">{score}</span>
      <figcaption className="score-band" aria-hidden="true">
        <span className="reveal"><span style={{ "--delay": "250ms" }}>{band.label}<span style={{ color: band.color }}>.</span></span></span>
      </figcaption>
    </figure>
  );
}

function Ledger({ parts }) {
  const earned = parts.filter((part) => part.points === part.max).length;
  return (
    <section className="ledger" aria-labelledby="ledger-title">
      <h2 className="col-head" id="ledger-title"><span>The ledger</span><span>{earned}/{parts.length} at full marks</span></h2>
      <p className="ledger-lede"><strong>{earned} of {parts.length}</strong> controls at full marks. Each line shows the points a control
        earns towards the score of 100.</p>
      <ul className="score-parts">
        {parts.map((part, i) => {
          const tone = part.points === part.max ? "full" : part.points === 0 ? "zero" : "";
          return (
            <li key={part.label} className={`ledger-line ${tone}`} title={part.detail}>
              <div className="ledger-top">
                <span className="ledger-label">{part.label}</span>
                <i aria-hidden="true" />
                <span className="ledger-points num">{part.points} / {part.max}</span>
              </div>
              <div className="ledger-rail" aria-hidden="true">
                <span style={{ width: `${(100 * part.points) / part.max}%`, animationDelay: `${400 + i * 90}ms` }} />
              </div>
              <p>{part.detail}</p>
            </li>
          );
        })}
      </ul>
    </section>
  );
}

function Figure({ tile, index }) {
  const missing = tile.value === null || tile.value === undefined;
  const shown = useCountUp(missing ? null : tile.value);
  const chip = tileChip(tile);
  return (
    <div className={`figure-cell ${missing ? "stat-missing" : ""}`} style={{ "--i": index }}>
      <div className="figure-head"><span>{tile.label}</span><span aria-hidden="true">{pad(index + 1)}</span></div>
      <strong className="figure-value">
        <span className="sr-only" data-testid={`stat-${tile.key}`}>{missing ? "—" : formatValue(tile.value)}</span>
        <span aria-hidden="true">{missing ? "—" : formatValue(shown)}</span>
      </strong>
      <span className={`chip-status ${chip.tone ?? ""}`.trim()}>{chip.label}</span>
      {tile.hint && <p className="figure-hint">{tile.hint}</p>}
    </div>
  );
}

function PillarStatus({ ok }) {
  if (ok === true) return <span className="pillar-status pass"><CircleCheck size={14} aria-hidden="true" /> Pass</span>;
  if (ok === false) return <span className="pillar-status fail"><CircleX size={14} aria-hidden="true" /> Fail</span>;
  return <span className="pillar-status unknown"><CircleDashed size={14} aria-hidden="true" /> Not checked</span>;
}

function CiaColumn({ result, lastStatus, error }) {
  const byPillar = Object.fromEntries((result?.pillars ?? []).map((p) => [p.pillar, p]));
  return (
    <section className="cia-col" aria-labelledby="cia-title">
      <h2 className="col-head" id="cia-title"><span>Lab 01 · CIA Triad</span><span>Live check</span></h2>
      <p className="col-note">Confidentiality with AES-256-GCM, Integrity with a SHA-256 tamper test, Availability with a timed
        database query — using the real crypto engine.</p>
      <div className="pillars">
        {PILLARS.map(({ pillar, title, what }) => {
          const found = byPillar[pillar];
          const state = found ? (found.ok ? "pass" : "fail") : "unknown";
          return (
            <section key={pillar} className={`pillar pillar-${state}`} data-testid={`pillar-${pillar}`}>
              <div className="pillar-head">
                <h3>{title}</h3>
                <PillarStatus ok={found?.ok} />
              </div>
              {found ? (
                <>
                  <ul className="pillar-checks">
                    {found.checks.map((check) => (
                      <li key={check.name}>
                        {check.ok ? <CircleCheck size={13} aria-hidden="true" className="ok" />
                          : <CircleX size={13} aria-hidden="true" className="bad" />}
                        {check.name}
                      </li>
                    ))}
                  </ul>
                  <p className="pillar-detail">{found.detail} <span className="muted">({found.ms} ms)</span></p>
                </>
              ) : (
                <p className="pillar-detail muted">{what}</p>
              )}
            </section>
          );
        })}
      </div>
      {lastStatus && !result && (
        <p className="col-note">Last check {lastStatus.ok ? "passed" : "FAILED"} {timeAgo(lastStatus.checked_at)}.</p>
      )}
      <ResultPanel error={error} />
    </section>
  );
}

function HeroSkeleton() {
  return (
    <div className="spread" aria-busy="true">
      <div className="hero-col">
        <span className="skeleton skel-numeral" />
        <p className="muted">Loading…</p>
      </div>
      <div className="ledger">
        {[0, 1, 2, 3, 4].map((i) => <span key={i} className="skeleton skel-line" />)}
      </div>
    </div>
  );
}

export default function Overview() {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);
  const [cia, setCia] = useState(null);
  const [ciaRunning, setCiaRunning] = useState(false);
  const [ciaError, setCiaError] = useState(null);

  const load = useCallback(async (signal) => {
    setLoading(true);
    setError(null);
    try {
      setData(await dashboardApi.overview({ signal }));
    } catch (err) {
      if (err.name !== "AbortError") setError(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    load(controller.signal);
    return () => controller.abort();
  }, [load]);

  async function runCia() {
    setCiaRunning(true);
    setCiaError(null);
    try {
      setCia(await dashboardApi.ciaCheck());
      await load();
    } catch (err) {
      setCiaError(err.message);
    } finally {
      setCiaRunning(false);
    }
  }

  const today = new Date().toLocaleDateString(undefined, { weekday: "long", day: "numeric", month: "long", year: "numeric" });

  return (
    <div className="page overview">
      <h1 className="sr-only">Overview</h1>
      <div className="running-head">
        <span>Monitor / Security posture — live from the crypto engine and activity log</span>
        <span>{today}</span>
      </div>

      <ResultPanel error={error} />

      {data ? (
        <div className={`spread ${loading ? "refreshing" : ""}`}>
          <div className="hero-col">
            <ScoreHero score={data.score} />
            <p className="hero-dek">The live security score of this PhishGuard installation — five controls, measured by the
              real crypto engine and the activity log. Nothing here is estimated.</p>
            <div className="form-actions hero-actions">
              <button type="button" className="btn btn-primary" onClick={runCia} disabled={ciaRunning}>
                <RefreshCw size={14} aria-hidden="true" className={ciaRunning ? "spin" : ""} /> Run CIA check
              </button>
              <button type="button" className="btn" onClick={() => load()} disabled={loading}>
                <RefreshCw size={14} aria-hidden="true" className={loading ? "spin" : ""} /> Refresh
              </button>
            </div>
          </div>
          <Ledger parts={data.score_parts} />
        </div>
      ) : (
        !error && <HeroSkeleton />
      )}

      {data && (
        <>
          <div className={`figures stagger ${loading ? "refreshing" : ""}`}>
            {data.tiles.map((tile, i) => <Figure key={tile.key} tile={tile} index={i} />)}
          </div>

          <div className="columns">
            <section className="activity-col" aria-labelledby="activity-title">
              <h2 className="col-head" id="activity-title"><span>Actions per day</span><span>Last 7 days · UTC</span></h2>
              <Suspense fallback={<p className="muted">Loading chart…</p>}>
                <ActivityChart days={data.activity_7d} />
              </Suspense>
            </section>

            <section className="log-col" aria-labelledby="log-title">
              <h2 className="col-head" id="log-title"><span>Activity log</span><span>Recent</span></h2>
              {data.recent.length === 0 ? (
                <p className="empty-line">Nothing yet — try a tool in the Cryptography Center.</p>
              ) : (
                <ol className="feed" data-testid="recent-activity">
                  {data.recent.map((item, i) => (
                    <li key={`${item.at}-${i}`}>
                      <time dateTime={item.at}>{timeAgo(item.at)}</time>
                      <span className={`feed-label ${/malicious|suspicious|phishing/i.test(item.label) ? "alert" : ""}`}>{item.label}</span>
                      {item.lab_number && <span className="feed-lab">Lab {pad(item.lab_number)}</span>}
                    </li>
                  ))}
                </ol>
              )}
            </section>

            <CiaColumn result={cia} lastStatus={data.cia} error={ciaError} />
          </div>

          <section className="contents" aria-labelledby="coverage-title">
            <h2 className="section-heading" id="coverage-title">
              Lab coverage <span className="kicker">{data.labs_used} of {data.labs.length} labs used</span>
            </h2>
            <div className="coverage-grid">
              {data.labs.map((lab) => (
                <Link key={lab.number} to={SECTION_PATH[lab.section] ?? "/"}
                      className={`coverage-cell ${lab.count > 0 ? "used" : ""}`} data-testid={`lab-${lab.number}`}>
                  <span className="coverage-number">Lab {pad(lab.number)}</span>
                  <span className="coverage-title">{lab.title}</span>
                  <span className="coverage-count">{lab.count > 0 ? `used ${lab.count}×` : "not used yet"}</span>
                </Link>
              ))}
            </div>
            <p className="legend">
              <span><span className="swatch changed" /> used at least once</span>
              <span><span className="swatch" /> not used yet</span>
            </p>
          </section>
        </>
      )}
    </div>
  );
}
