import { Link } from "react-router-dom";
import { ArrowRight } from "lucide-react";
import LabList from "./LabList.jsx";
import { SECTIONS, formatPhases } from "../sections.js";

/** A designed "forthcoming" spread for a section that a later BUILD.md phase will build. */
export default function SectionPlaceholder({ path }) {
  const index = SECTIONS.findIndex((s) => s.path === path);
  const { label, icon: Icon, description, phases } = SECTIONS[index];

  return (
    <div className="page placeholder-page">
      <header className="page-header">
        <div className="running-head">
          <span className="kicker">Section {String(index + 1).padStart(2, "0")} · {formatPhases(phases)}</span>
          <span className="kicker"><Icon size={14} aria-hidden="true" /> Forthcoming</span>
        </div>
        <h1 className="page-title"><span className="reveal"><span>{label}</span></span></h1>
        <p className="page-standfirst">{description}</p>
      </header>

      <section className="empty-card forthcoming">
        <span className="forthcoming-word" aria-hidden="true">Soon<span className="acc">.</span></span>
        <div className="forthcoming-copy">
          <span className="eyebrow">Coming soon</span>
          <h3>{label} is on the way</h3>
          <p>This section is built in {formatPhases(phases)} of docs/BUILD.md. Its labs are listed below; the tools that
            already exist are one jump away.</p>
          <Link to="/crypto" className="text-link">Meanwhile, open the Cryptography Center <ArrowRight size={14} aria-hidden="true" style={{ display: "inline", verticalAlign: "-2px" }} /></Link>
        </div>
      </section>

      <h2 className="section-heading">Labs in this section</h2>
      <LabList section={label} />
    </div>
  );
}
