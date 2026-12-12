import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

const shortDay = (iso) =>
  new Date(`${iso}T00:00:00Z`).toLocaleDateString(undefined, { weekday: "short", day: "numeric", timeZone: "UTC" });
const longDay = (iso) =>
  new Date(`${iso}T00:00:00Z`).toLocaleDateString(undefined, {
    weekday: "long", day: "numeric", month: "long", timeZone: "UTC",
  });

/** Clean y-axis ticks (steps of 1, 2 or 5 × 10ⁿ, about four intervals): 0 / 50 / 100 / 150 / 200. */
function niceTicks(max) {
  if (max <= 4) return [0, 1, 2, 3, 4];
  const raw = max / 4;
  const magnitude = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 5, 10].map((m) => m * magnitude).find((s) => s >= raw);
  const top = Math.ceil(max / step) * step;
  return Array.from({ length: top / step + 1 }, (_, i) => i * step);
}

/** Crosshair readout: the number leads, the day follows. */
function ChartTooltip({ active, payload }) {
  if (!active || !payload?.length) return null;
  const row = payload[0].payload;
  return (
    <div className="chart-tooltip">
      <strong>{row.count} {row.count === 1 ? "action" : "actions"}</strong>
      <span>{row.long}</span>
    </div>
  );
}

/**
 * Actions per day over the last 7 days — one series, so no legend (the card
 * title names it). Line 2 px, markers 8 px with a surface ring, 10 % area wash,
 * hairline grid, crosshair tooltip, and a table view with the same numbers.
 */
export default function ActivityChart({ days }) {
  const data = days.map((day) => ({ ...day, label: shortDay(day.date), long: longDay(day.date) }));
  const ticks = niceTicks(Math.max(...data.map((day) => day.count)));
  return (
    <>
      <div className="chart" role="img" aria-label="Actions per day over the last 7 days">
        <ResponsiveContainer width="100%" height={240}>
          <AreaChart data={data} margin={{ top: 12, right: 16, bottom: 0, left: 0 }}>
            <defs>
              {/* Area wash fades from the series colour to transparent. */}
              <linearGradient id="activity-fill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="var(--viz-series-hi)" stopOpacity={0.32} />
                <stop offset="100%" stopColor="var(--viz-series-1)" stopOpacity={0} />
              </linearGradient>
              <linearGradient id="activity-line" x1="0" y1="0" x2="1" y2="0">
                <stop offset="0%" stopColor="var(--viz-series-1)" />
                <stop offset="100%" stopColor="var(--viz-series-hi)" />
              </linearGradient>
            </defs>
            <CartesianGrid vertical={false} stroke="var(--viz-grid)" strokeDasharray="2 6" />
            <XAxis dataKey="label" tickLine={false} axisLine={false} tickMargin={10}
                   tick={{ fill: "var(--text-muted)", fontSize: 12 }} />
            <YAxis allowDecimals={false} width={36} tickLine={false} axisLine={false} ticks={ticks}
                   domain={[0, ticks[ticks.length - 1]]} tick={{ fill: "var(--text-muted)", fontSize: 12 }} />
            <Tooltip cursor={{ stroke: "var(--accent-line)", strokeWidth: 1, strokeDasharray: "3 3" }}
                     content={<ChartTooltip />} isAnimationActive={false} />
            <Area type="monotone" dataKey="count" stroke="url(#activity-line)" strokeWidth={2.5}
                  fill="url(#activity-fill)" fillOpacity={1} isAnimationActive={false}
                  dot={{ r: 3.5, fill: "var(--bg)", stroke: "var(--viz-series-hi)", strokeWidth: 2 }}
                  activeDot={{ r: 6, fill: "var(--viz-series-hi)", stroke: "var(--bg)", strokeWidth: 3,
                               className: "chart-active-dot" }} />
          </AreaChart>
        </ResponsiveContainer>
      </div>
      <details className="table-view">
        <summary>View as table</summary>
        <table className="data-table">
          <thead><tr><th>Day (UTC)</th><th className="num">Actions</th></tr></thead>
          <tbody>
            {data.map((day) => (
              <tr key={day.date}><td>{day.long}</td><td className="num">{day.count}</td></tr>
            ))}
          </tbody>
        </table>
      </details>
    </>
  );
}
