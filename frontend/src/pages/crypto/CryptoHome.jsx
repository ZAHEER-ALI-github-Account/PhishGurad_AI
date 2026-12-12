import { Link } from "react-router-dom";
import { ArrowRight, ChartColumn, KeyRound } from "lucide-react";
import { GROUPS, TOOLS } from "./tools.js";

/** Cryptography Center landing page: every tool, grouped by family. */
export default function CryptoHome() {
  return (
    <div className="page">
      <header className="page-header">
        <KeyRound size={28} className="page-icon" aria-hidden="true" />
        <div>
          <h1>Cryptography Center</h1>
          <p className="muted">
            Encrypt, decrypt and see every step — from the classical ciphers of Labs 04–06 to the AES, RSA and
            signatures that protect the internet today (Lab 11).
          </p>
        </div>
      </header>

      <Link to="/crypto/compare" className="compare-banner">
        <ChartColumn size={22} className="icon-tile" aria-hidden="true" />
        <span>
          <strong>Compare all ciphers</strong>
          <span className="muted">Live speed test on 1 KB and the key space of every tool.</span>
        </span>
        <ArrowRight size={18} aria-hidden="true" className="banner-arrow" />
      </Link>

      {GROUPS.map((group) => (
        <section key={group.id} className="tool-group" aria-labelledby={`group-${group.id}`}>
          <h2 id={`group-${group.id}`} className="section-heading">{group.title}</h2>
          <p className="muted small">{group.blurb}</p>
          <div className="grid tool-grid">
            {TOOLS.filter((tool) => tool.group === group.id).map(({ path, title, lab, secure, icon: Icon, description }) => (
              <Link key={path} to={`/crypto/${path}`} className="tool-card">
                <div className="tool-card-head">
                  <Icon size={20} className="card-icon" aria-hidden="true" />
                  <h3>{title}</h3>
                  <span className="badge">Lab {String(lab).padStart(2, "0")}</span>
                </div>
                <p className="muted">{description}</p>
                <span className={`tag ${secure ? "tag-secure" : "tag-educational"}`}>
                  {secure ? "Secure" : "Educational"}
                </span>
              </Link>
            ))}
          </div>
        </section>
      ))}
    </div>
  );
}
