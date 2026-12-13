import { useCallback, useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";
import { Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import Card from "../../components/Card.jsx";
import ResultPanel from "../../components/ResultPanel.jsx";
import ToolHeader from "../../components/ToolHeader.jsx";
import { cryptoApi } from "../../services/api.js";

const SECURITY_LABEL = {
  educational: "Educational",
  secure: "Secure",
  broken: "Broken",
  "not-encryption": "Not encryption",
};

/** 0.0042 → "4.2 µs", 0.31 → "310 µs", 2.5 → "2.50 ms", 104 → "104 ms". */
function formatMs(ms) {
  if (ms === null || ms === undefined) return "—";
  if (ms < 1) return `${(ms * 1000).toFixed(ms < 0.01 ? 1 : 0)} µs`;
  return `${ms.toFixed(ms < 10 ? 2 : 0)} ms`;
}

const formatBits = (bits) => (bits === null || bits === undefined ? "—" : `${Math.round(bits)} bits`);

/** Hover readout: the value leads, the tool name follows. */
function ChartTooltip({ active, payload, format }) {
  if (!active || !payload?.length) return null;
  const row = payload[0].payload;
  return (
    <div className="chart-tooltip">
      <strong>{format(row.value)}</strong>
      <span>{row.name}</span>
    </div>
  );
}

/** Horizontal rule-bars: square ends, hairline grid, hover readout; secure tools in the accent, the rest in grey. */
function HorizontalBars({ data, axis, format, label }) {
  return (
    <div className="chart" role="img" aria-label={label}>
      <ResponsiveContainer width="100%" height={data.length * 28 + 40}>
        <BarChart data={data} layout="vertical" margin={{ top: 4, right: 20, bottom: 4, left: 0 }} barCategoryGap={4}>
          <CartesianGrid horizontal={false} stroke="var(--viz-grid)" />
          <XAxis type="number" {...axis} axisLine={{ stroke: "var(--rule-2)" }} tickLine={false} tickMargin={8}
                 tick={{ fill: "var(--muted)", fontSize: 11, fontFamily: "var(--font-mono)" }} />
          <YAxis type="category" dataKey="name" width={150} interval={0} axisLine={false} tickLine={false}
                 tick={{ fill: "var(--soft)", fontSize: 11, fontFamily: "var(--font-mono)" }} />
          <Tooltip cursor={{ fill: "rgba(242, 242, 236, 0.04)" }} content={<ChartTooltip format={format} />}
                   isAnimationActive={false} />
          <Bar dataKey="value" radius={0} maxBarSize={12} isAnimationActive={false}>
            {data.map((d) => <Cell key={d.name} fill={d.secure ? "var(--acc)" : "var(--muted)"} />)}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
      <p className="legend" aria-hidden="true">
        <span><span className="swatch changed" /> Secure</span>
        <span><span className="swatch" style={{ background: "var(--muted)", borderColor: "var(--muted)" }} /> Educational, broken or not encryption</span>
      </p>
    </div>
  );
}

function SpeedChart({ rows }) {
  const data = rows
    .filter((r) => r.ms_per_kb !== null)
    .map((r) => ({ name: r.name, value: r.ms_per_kb, secure: r.security === "secure" }))
    .sort((a, b) => a.value - b.value);
  const values = data.map((d) => d.value);
  // Log scale: the fastest and slowest tools differ by over 10 000×, so a linear axis would hide most bars.
  const lo = 10 ** Math.floor(Math.log10(Math.min(...values)));
  const hi = 10 ** Math.ceil(Math.log10(Math.max(...values)));
  const ticks = [];
  for (let t = lo; t <= hi * 1.0001; t *= 10) ticks.push(Number(t.toPrecision(1)));

  return (
    <HorizontalBars data={data} format={formatMs} label="Time to process 1 KB per tool, log scale"
                    axis={{ scale: "log", domain: [lo, hi], ticks, tickFormatter: formatMs, allowDataOverflow: true }} />
  );
}

function KeySpaceChart({ rows }) {
  const data = rows
    .filter((r) => r.security_bits !== null)
    .map((r) => ({ name: r.name, value: r.security_bits, secure: r.security === "secure" }))
    .sort((a, b) => b.value - a.value);
  return (
    <HorizontalBars data={data} format={formatBits} label="Key space per tool, in bits"
                    axis={{ domain: [0, 256], ticks: [0, 64, 128, 192, 256] }} />
  );
}

export default function Compare() {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  const load = useCallback(async (signal) => {
    setLoading(true);
    setError(null);
    try {
      setData(await cryptoApi.compare({ signal }));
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

  return (
    <div className="page">
      <ToolHeader title="Compare all ciphers" lab={4} secure
                  intro="Every tool processes the same 1 KB of text on the server, live. Classical ciphers are fast but have tiny key spaces; modern ones are fast AND have astronomically large key spaces." />

      <div className="form-actions">
        <button type="button" className="btn" disabled={loading} onClick={() => load()}>
          <RefreshCw size={16} aria-hidden="true" className={loading ? "spin" : ""} /> Run the benchmark again
        </button>
        {loading && <span className="muted small">Running live benchmark…</span>}
      </div>

      <ResultPanel error={error} />

      {data && (
        <div className={loading ? "refreshing" : ""}>
          <div className="chart-pair">
            <Card title="Time to process 1 KB (log scale, shorter is faster)" className="chart-card">
              <SpeedChart rows={data.rows} />
              <p className="muted small">AES with a password is slow on purpose — Scrypt makes every password guess expensive.</p>
            </Card>
            <Card title="Key space in bits (longer is stronger)" className="chart-card">
              <KeySpaceChart rows={data.rows} />
              <p className="muted small">Bits = log₂ of the number of keys an attacker must try. 128 bits is out of reach for any computer.</p>
            </Card>
          </div>

          <Card title="All tools" className="chart-card">
            <div className="table-wrap" tabIndex={0} role="region" aria-label="All tools, scrollable table">
              <table className="data-table compare-table">
                <thead>
                  <tr>
                    <th>Tool</th><th>Category</th><th>Lab</th><th>Security</th><th>Key space</th>
                    <th className="num">Bits</th><th className="num">Per 1 KB</th>
                  </tr>
                </thead>
                <tbody>
                  {data.rows.map((row) => (
                    <tr key={row.id}>
                      <td>
                        {row.name}
                        {row.note && <span className="cell-note">{row.note}</span>}
                      </td>
                      <td>{row.category.replace("classical-", "")}</td>
                      <td className="num">{String(row.lab).padStart(2, "0")}</td>
                      <td>
                        <span className={`tag ${row.security === "secure" ? "tag-secure" : "tag-educational"}`}>
                          {SECURITY_LABEL[row.security] ?? row.security}
                        </span>
                      </td>
                      <td>{row.key_space}</td>
                      <td className="num">{row.security_bits === null ? "—" : Math.round(row.security_bits)}</td>
                      <td className="num">{formatMs(row.ms_per_kb)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        </div>
      )}
    </div>
  );
}
