import { Link } from "react-router-dom";
import { EyeOff, Fingerprint, KeyRound, ShieldAlert } from "lucide-react";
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
    <div className="page">
      <header className="page-header">
        <Fingerprint size={28} className="page-icon" aria-hidden="true" />
        <div>
          <h1>Digital Security</h1>
          <p className="muted">Password security, threat library and steganography.</p>
        </div>
      </header>

      <div className="grid tool-grid">
        {TOOLS.map(({ to, title, lab, icon: Icon, description }) => (
          <Link key={to} to={to} className="tool-card">
            <div className="tool-card-head">
              <Icon size={20} className="card-icon" aria-hidden="true" />
              <h3>{title}</h3>
              <span className="badge">Lab {String(lab).padStart(2, "0")}</span>
            </div>
            <p className="muted">{description}</p>
          </Link>
        ))}
      </div>

      <h2 className="section-heading">Labs in this section</h2>
      <LabList section="Digital Security" />
    </div>
  );
}
