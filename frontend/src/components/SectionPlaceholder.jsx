import LabList from "./LabList.jsx";
import { SECTIONS, formatPhases } from "../sections.js";

/** Placeholder page for a section that a later BUILD.md phase will build. */
export default function SectionPlaceholder({ path }) {
  const { label, icon: Icon, description, phases } = SECTIONS.find((s) => s.path === path);

  return (
    <div className="page">
      <header className="page-header">
        <Icon size={28} className="page-icon" aria-hidden="true" />
        <div>
          <span className="eyebrow">{formatPhases(phases)}</span>
          <h1>{label}</h1>
          <p className="muted">{description}</p>
        </div>
      </header>

      <section className="card empty-card">
        <Icon size={28} className="icon-tile empty-icon" aria-hidden="true" />
        <span className="eyebrow">Coming soon</span>
        <h3>{label} is on the way</h3>
        <p>This section is built in {formatPhases(phases)} of BUILD.md.</p>
      </section>

      <h2 className="section-heading">Labs in this section</h2>
      <LabList section={label} />
    </div>
  );
}
