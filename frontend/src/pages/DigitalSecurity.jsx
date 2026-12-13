import { Link } from "react-router-dom";
import { ArrowUpRight, EyeOff, KeyRound, ShieldAlert } from "lucide-react";
import LabList from "../components/LabList.jsx";

const TOOLS = [
  { to: "/digital/password", title: "Password security", lab: 3, icon: KeyRound,
    description: "Strength analyzer, hashing demo (MD5 → Argon2id) and a secure password generator." },
  { to: "/digital/threats", title: "Threats & vulnerabilities", lab: 2, icon: ShieldAlert,
    description: "A library of 16 common threats and a 15-question vulnerability checklist." },
  { to: "/digital/stego", title: "Steganography", lab: 12, icon: EyeOff,
    description: "Hide a message inside a PNG image — optionally encrypted first." },
];

/** Digital Security: password security (Lab 03), threats (Lab 02) and steganography (Lab 12). */
export default function DigitalSecurity() {
  return (
    <div className="page digital-page">
      <header className="page-header">
        <div className="running-head">
          <span className="kicker">Section 06 · Protect</span>
          <span className="kicker">Labs 02, 03, 12</span>
        </div>
        <h1 className="page-title"><span className="reveal"><span>Digital Security</span></span></h1>
        <p className="page-standfirst">Password security, threat library and steganography.</p>
      </header>

      <ol className="feature-list stagger">
        {TOOLS.map(({ to, title, lab, icon: Icon, description }, i) => (
          <li key={to} style={{ "--i": i }}>
            <Link to={to} className="feature-row spot">
              <span className="feature-n" aria-hidden="true">{String(i + 1).padStart(2, "0")}</span>
              <span className="feature-main">
                <span className="feature-title">{title}</span>
                <span className="feature-desc">{description}</span>
              </span>
              <span className="feature-meta">
                <Icon size={22} className="icon-tile" aria-hidden="true" />
                <span className="badge">Lab {String(lab).padStart(2, "0")}</span>
              </span>
              <ArrowUpRight size={28} className="feature-go" aria-hidden="true" />
            </Link>
          </li>
        ))}
      </ol>

      <h2 className="section-heading">Labs in this section</h2>
      <LabList section="Digital Security" />
    </div>
  );
}
