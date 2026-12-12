import { useState } from "react";
import { ChevronDown, ChevronLeft, ChevronRight } from "lucide-react";

const MAX_ROWS = 60;

const isPlainObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const isPrimitive = (value) => value === null || typeof value !== "object";

function cellText(value) {
  if (value === null || value === undefined) return "·";
  if (value === " ") return "␣";
  if (Array.isArray(value)) return value.map(cellText).join(" ");
  if (isPlainObject(value)) {
    return Object.entries(value)
      .map(([k, v]) => `${k} ${cellText(v)}`)
      .join(", ");
  }
  return String(value);
}

function MoreRows({ total }) {
  return total > MAX_ROWS ? <p className="muted small">…and {total - MAX_ROWS} more.</p> : null;
}

/** Renders a step's `data`: tables for lists of objects, grids for 2-D lists, chips for lists. */
export function StepData({ data }) {
  if (data === null || data === undefined) return null;

  if (Array.isArray(data)) {
    if (data.length === 0) return null;
    if (data.every(isPlainObject)) {
      const columns = Object.keys(data[0]);
      return (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>{columns.map((c) => <th key={c}>{c.replaceAll("_", " ")}</th>)}</tr>
            </thead>
            <tbody>
              {data.slice(0, MAX_ROWS).map((row, i) => (
                <tr key={i}>{columns.map((c) => <td key={c}>{cellText(row[c])}</td>)}</tr>
              ))}
            </tbody>
          </table>
          <MoreRows total={data.length} />
        </div>
      );
    }
    if (data.every(Array.isArray)) {
      return (
        <div className="table-wrap">
          <table className="data-grid">
            <tbody>
              {data.slice(0, MAX_ROWS).map((row, r) => (
                <tr key={r}>
                  {row.slice(0, MAX_ROWS).map((cell, c) => (
                    <td key={c} className={cell === null ? "empty" : ""}>{cellText(cell)}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
          <MoreRows total={data.length} />
        </div>
      );
    }
    return (
      <div className="chips">
        {data.slice(0, 200).map((item, i) => <span key={i} className="chip">{cellText(item)}</span>)}
        {data.length > 200 && <span className="muted small">…and {data.length - 200} more</span>}
      </div>
    );
  }

  if (isPlainObject(data)) {
    return (
      <dl className="kv">
        {Object.entries(data).map(([k, v]) => (
          <div key={k} className="kv-row">
            <dt>{k.replaceAll("_", " ")}</dt>
            <dd>{isPrimitive(v) ? <code>{cellText(v)}</code> : <StepData data={v} />}</dd>
          </div>
        ))}
      </dl>
    );
  }
  return <code>{String(data)}</code>;
}

/**
 * Collapsible, step-by-step explanation of a cipher run.
 * Controlled with `active` / `onSelect` so a visual widget can follow the
 * selected step (e.g. the Playfair square highlights the selected pair).
 */
export default function CipherStepper({ steps, active, onSelect, defaultOpen = false }) {
  const [open, setOpen] = useState(defaultOpen);
  const [ownActive, setOwnActive] = useState(0);
  if (!steps || steps.length === 0) return null;

  const current = Math.min(active ?? ownActive, steps.length - 1);
  const select = (index) => (onSelect ? onSelect(index) : setOwnActive(index));

  return (
    <section className="stepper">
      <button type="button" className="stepper-toggle" aria-expanded={open} onClick={() => setOpen(!open)}>
        {open ? <ChevronDown size={18} aria-hidden="true" /> : <ChevronRight size={18} aria-hidden="true" />}
        Step-by-step explanation
        <span className="muted">({steps.length} steps)</span>
      </button>

      {open && (
        <div className="stepper-body">
          <div className="stepper-nav">
            <button type="button" className="btn btn-ghost btn-sm" disabled={current === 0}
                    onClick={() => select(current - 1)}>
              <ChevronLeft size={14} aria-hidden="true" /> Previous
            </button>
            <span className="muted small">Step {current + 1} of {steps.length}</span>
            <button type="button" className="btn btn-ghost btn-sm" disabled={current === steps.length - 1}
                    onClick={() => select(current + 1)}>
              Next <ChevronRight size={14} aria-hidden="true" />
            </button>
          </div>
          <ol className="step-list">
            {steps.map((step, i) => (
              <li key={i} className={i === current ? "step active" : "step"}>
                <button type="button" className="step-title" aria-expanded={i === current} onClick={() => select(i)}>
                  <span className="step-number">{i + 1}</span>
                  {step.title}
                </button>
                {i === current && (
                  <div className="step-detail">
                    <p>{step.detail}</p>
                    <StepData data={step.data} />
                  </div>
                )}
              </li>
            ))}
          </ol>
        </div>
      )}
    </section>
  );
}
