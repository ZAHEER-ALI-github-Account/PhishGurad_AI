import { useEffect, useState } from "react";
import { formatPhases } from "../sections.js";
import { getLabs } from "../services/api.js";

/** Contents list of labs from /api/labs, optionally only the labs of one section. */
export default function LabList({ section }) {
  const [labs, setLabs] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    const controller = new AbortController();
    getLabs({ signal: controller.signal })
      .then(setLabs)
      .catch((err) => {
        if (err.name !== "AbortError") setError(err.message);
      });
    return () => controller.abort();
  }, []);

  if (error) return <p className="notice notice-error">Could not load the labs. {error}</p>;
  if (!labs) {
    return (
      <div className="lab-list" aria-busy="true">
        <p className="sr-only">Loading labs…</p>
        {[0, 1].map((i) => <span key={i} className="skeleton lab-skeleton" />)}
      </div>
    );
  }

  const shown = section ? labs.filter((lab) => lab.section === section) : labs;
  if (shown.length === 0) {
    return <p className="muted lab-empty">This section brings together results from all the labs.</p>;
  }

  return (
    <ol className="lab-list stagger">
      {shown.map((lab, i) => (
        <li key={lab.number} className="lab-card" style={{ "--i": i }}>
          <span className="lab-no" aria-hidden="true">{String(lab.number).padStart(2, "0")}</span>
          <div className="lab-body">
            <h3>
              <span className="sr-only">Lab {String(lab.number).padStart(2, "0")}: </span>
              {lab.title}
            </h3>
            <p className="lab-feature">{lab.feature}</p>
            <ul className="lab-objectives">
              {lab.objectives.map((objective) => <li key={objective}>{objective}</li>)}
            </ul>
          </div>
          <div className="lab-meta">
            <span className="badge">Lab {String(lab.number).padStart(2, "0")}</span>
            <span>{lab.section}</span>
            <span>{formatPhases(lab.phase)}</span>
          </div>
        </li>
      ))}
    </ol>
  );
}
