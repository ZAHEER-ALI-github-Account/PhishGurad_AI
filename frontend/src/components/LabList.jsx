import { useEffect, useState } from "react";
import Card from "./Card.jsx";
import { formatPhases } from "../sections.js";
import { getLabs } from "../services/api.js";

/** Grid of lab cards from /api/labs, optionally only the labs of one sidebar section. */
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
  if (!labs) return <p className="muted">Loading labs…</p>;

  const shown = section ? labs.filter((lab) => lab.section === section) : labs;
  if (shown.length === 0) {
    return <p className="muted">This section brings together results from all the labs.</p>;
  }

  return (
    <div className="grid">
      {shown.map((lab) => (
        <Card
          key={lab.number}
          className="lab-card"
          title={lab.title}
          badge={`Lab ${String(lab.number).padStart(2, "0")}`}
        >
          <p className="lab-feature">{lab.feature}</p>
          <ul className="lab-objectives">
            {lab.objectives.map((objective) => (
              <li key={objective}>{objective}</li>
            ))}
          </ul>
          <div className="lab-meta">
            <span>{lab.section}</span>
            <span>{formatPhases(lab.phase)}</span>
          </div>
        </Card>
      ))}
    </div>
  );
}
