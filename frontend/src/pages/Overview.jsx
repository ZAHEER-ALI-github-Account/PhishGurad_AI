import { lazy, Suspense, useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  CircleCheck,
  CircleDashed,
  CircleX,
  FileWarning,
  Fingerprint,
  History,
  KeyRound,
  LayoutDashboard,
  ListChecks,
  LockKeyhole,
  RefreshCw,
  ScanSearch,
  Server,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import Card from "../components/Card.jsx";
import ResultPanel from "../components/ResultPanel.jsx";
import ScoreRing from "../components/ScoreRing.jsx";
import StatTile from "../components/StatTile.jsx";
import { SECTIONS } from "../sections.js";
import { dashboardApi } from "../services/api.js";

// The chart pulls in the charting library, so it loads after the rest of the page.
const ActivityChart = lazy(() => import("../components/ActivityChart.jsx"));

const TILE_ICONS = { scans: ScanSearch, crypto_ops: KeyRound, threats: ShieldAlert, risks: FileWarning };
const PILLARS = [
  { pillar: "confidentiality", title: "Confidentiality", icon: LockKeyhole, what: "Only authorised people can read data." },
  { pillar: "integrity", title: "Integrity", icon: Fingerprint, what: "Changes cannot go unnoticed." },
  { pillar: "availability", title: "Availability", icon: Server, what: "The system works when needed." },
];
const SECTION_PATH = Object.fromEntries(SECTIONS.map((s) => [s.label, s.path]));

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

function PillarStatus({ ok }) {
  if (ok === true) return <span className="pillar-status pass"><CircleCheck size={16} aria-hidden="true" /> Pass</span>;
  if (ok === false) return <span className="pillar-status fail"><CircleX size={16} aria-hidden="true" /> Fail</span>;
  return <span className="pillar-status unknown"><CircleDashed size={16} aria-hidden="true" /> Not checked</span>;
}

function CiaCard({ result, lastStatus, onRun, running, error, className = "" }) {
  const byPillar = Object.fromEntries((result?.pillars ?? []).map((p) => [p.pillar, p]));
  return (
    <Card eyebrow="Lab 01 · Live check" title="CIA Triad" icon={ListChecks} className={`cia-card ${className}`}>
      <p className="muted small">
        Confidentiality with AES-256-GCM, Integrity with a SHA-256 tamper test, Availability with a timed
        database query — using the real crypto engine.
      </p>
      <div className="pillars">
        {PILLARS.map(({ pillar, title, icon: Icon, what }) => {
          const found = byPillar[pillar];
          const state = found ? (found.ok ? "pass" : "fail") : "unknown";
          return (
            <section key={pillar} className={`pillar pillar-${state}`} data-testid={`pillar-${pillar}`}>
              <div className="pillar-head">
                <Icon size={16} className="icon-tile" aria-hidden="true" />
                <h3>{title}</h3>
              </div>
              <PillarStatus ok={found?.ok} />
              {found ? (
                <>
                  <ul className="pillar-checks">
                    {found.checks.map((check) => (
                      <li key={check.name}>
                        {check.ok ? <CircleCheck size={14} aria-hidden="true" className="ok" />
                          : <CircleX size={14} aria-hidden="true" className="bad" />}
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
      <div className="form-actions">
        <button type="button" className="btn btn-primary" onClick={onRun} disabled={running}>
          <RefreshCw size={16} aria-hidden="true" className={running ? "spin" : ""} /> Run CIA check
        </button>
        {lastStatus && !result && (
          <span className="muted small">
            Last check {lastStatus.ok ? "passed" : "FAILED"} {timeAgo(lastStatus.checked_at)}.
          </span>
        )}
      </div>
      <ResultPanel error={error} />
    </Card>
  );
}

function ScoreCard({ score, parts, className = "" }) {
  const earned = parts.filter((part) => part.points === part.max).length;
  return (
    <Card eyebrow="Security posture" title="Security score" icon={ShieldCheck}
          className={`score-card score-hero glow-card ${className}`}>
      <div className="score-body">
        <ScoreRing score={score} size={200} stroke={14} />
        <div className="score-summary">
          <p className="score-lede">
            <strong>{earned} of {parts.length}</strong> controls at full marks. Each bar shows the points a
            control earns towards the score of 100.
          </p>
          <ul className="score-parts">
          {parts.map((part) => (
            <li key={part.label} title={part.detail}>
              <div className="score-part-head">
                <span>{part.label}</span>
                <span className="num">{part.points} / {part.max}</span>
              </div>
              <div className="score-part-bar" aria-hidden="true">
                <span style={{ width: `${(100 * part.points) / part.max}%` }} />
              </div>
              <p className="muted small">{part.detail}</p>
            </li>
          ))}
          </ul>
        </div>
      </div>
    </Card>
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

  return (
    <div className="page">
      <header className="page-header overview-header">
        <LayoutDashboard size={28} className="page-icon" aria-hidden="true" />
        <div>
          <span className="eyebrow">Dashboard</span>
          <h1>Overview</h1>
          <p className="muted">Live security status of PhishGuard AI, built from the real crypto engine and activity log.</p>
        </div>
        <button type="button" className="btn btn-sm header-action" onClick={() => load()} disabled={loading}>
          <RefreshCw size={14} aria-hidden="true" className={loading ? "spin" : ""} /> Refresh
        </button>
      </header>

      <ResultPanel error={error} />

      <div className="bento">
        {data ? (
          <ScoreCard score={data.score} parts={data.score_parts} className="col-8" />
        ) : (
          <Card title="Security score" className="col-8"><p className="muted">Loading…</p></Card>
        )}
        <CiaCard result={cia} lastStatus={data?.cia} onRun={runCia} running={ciaRunning} error={ciaError}
                 className="col-4" />
      </div>

      {data && (
        <div className={`bento ${loading ? "refreshing" : ""}`}>
          {data.tiles.map((tile) => (
            <StatTile key={tile.key} id={tile.key} label={tile.label} value={tile.value} hint={tile.hint}
                      icon={TILE_ICONS[tile.key]} chip={tileChip(tile)} className="col-3" />
          ))}

          <Card eyebrow="Last 7 days" title="Actions per day" icon={Activity} className="chart-card col-8">
            <Suspense fallback={<p className="muted">Loading chart…</p>}>
              <ActivityChart days={data.activity_7d} />
            </Suspense>
          </Card>
          <Card eyebrow="Activity log" title="Recent activity" icon={History} className="col-4">
            {data.recent.length === 0 ? (
              <p className="muted">Nothing yet — try a tool in the Cryptography Center.</p>
            ) : (
              <ol className="feed" data-testid="recent-activity">
                {data.recent.map((item, i) => (
                  <li key={`${item.at}-${i}`}>
                    <span className="feed-dot" aria-hidden="true" />
                    <span className="feed-label">{item.label}</span>
                    <span className="feed-meta">
                      {item.lab_number && <span className="badge">Lab {String(item.lab_number).padStart(2, "0")}</span>}
                      <time dateTime={item.at}>{timeAgo(item.at)}</time>
                    </span>
                  </li>
                ))}
              </ol>
            )}
          </Card>

          <Card eyebrow={`${data.labs_used} of ${data.labs.length} labs used`} title="Lab coverage" icon={ListChecks}
                className="col-12">
            <div className="coverage-grid">
              {data.labs.map((lab) => (
                <Link key={lab.number} to={SECTION_PATH[lab.section] ?? "/"}
                      className={`coverage-cell ${lab.count > 0 ? "used" : ""}`}
                      data-testid={`lab-${lab.number}`}>
                  <span className="coverage-number">Lab {String(lab.number).padStart(2, "0")}</span>
                  <span className="coverage-title">{lab.title}</span>
                  <span className="coverage-count">{lab.count > 0 ? `used ${lab.count}×` : "not used yet"}</span>
                </Link>
              ))}
            </div>
            <p className="legend">
              <span><span className="swatch changed" /> used at least once</span>
              <span><span className="swatch" /> not used yet</span>
            </p>
          </Card>
        </div>
      )}
    </div>
  );
}
