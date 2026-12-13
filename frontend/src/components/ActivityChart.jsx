import { useState } from "react";

const shortDay = (iso) =>
  new Date(`${iso}T00:00:00Z`).toLocaleDateString(undefined, { weekday: "short", day: "numeric", timeZone: "UTC" });
const longDay = (iso) =>
  new Date(`${iso}T00:00:00Z`).toLocaleDateString(undefined, {
    weekday: "long", day: "numeric", month: "long", timeZone: "UTC",
  });

/** Clean scale ticks (steps of 1, 2 or 5 × 10ⁿ, about four intervals): 0 / 50 / 100 / 150 / 200. */
function niceTicks(max) {
  if (max <= 4) return [0, 1, 2, 3, 4];
  const raw = max / 4;
  const magnitude = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 5, 10].map((m) => m * magnitude).find((s) => s >= raw);
  const top = Math.ceil(max / step) * step;
  return Array.from({ length: top / step + 1 }, (_, i) => i * step);
}

/**
 * Actions per day over the last 7 days, set as typographic rule-bars on a shared scale.
 * Hovering or focusing a day shows its readout (count first, then the full date);
 * "View as table" gives the same numbers as a table.
 */
export default function ActivityChart({ days }) {
  const data = days.map((day) => ({ ...day, label: shortDay(day.date), long: longDay(day.date) }));
  const ticks = niceTicks(Math.max(...data.map((day) => day.count)));
  const top = ticks[ticks.length - 1];
  const busiest = data.reduce((best, day) => (day.count > best.count ? day : best), data[0]);
  const [active, setActive] = useState(null);
  const shown = active ?? busiest;

  return (
    <>
      <p className="chart-readout" aria-live="polite">
        <strong>{shown.count} {shown.count === 1 ? "action" : "actions"}</strong>
        <span>{shown.long}{active ? "" : shown.count ? " · busiest day" : ""}</span>
      </p>
      <ol className="day-bars" aria-label="Actions per day over the last 7 days">
        {data.map((day) => (
          <li key={day.date} tabIndex={0} className={`${day.count === top && day.count ? "peak" : ""} ${active?.date === day.date ? "on" : ""}`}
              onMouseEnter={() => setActive(day)} onMouseLeave={() => setActive(null)}
              onFocus={() => setActive(day)} onBlur={() => setActive(null)}
              aria-label={`${day.long}: ${day.count} ${day.count === 1 ? "action" : "actions"}`}>
            <span className="day-label">{day.label}</span>
            <span className="day-track"><span className={`day-bar ${day.count ? "" : "zero"}`} style={{ width: `${(100 * day.count) / top}%` }} /></span>
            <span className="day-count num">{day.count}</span>
          </li>
        ))}
      </ol>
      <div className="day-scale" aria-hidden="true">
        {ticks.map((t) => <span key={t} style={{ left: `${(100 * t) / top}%` }}>{t}</span>)}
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
