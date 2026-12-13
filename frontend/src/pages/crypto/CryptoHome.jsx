import { Link } from "react-router-dom";
import { ArrowRight, ArrowUpRight } from "lucide-react";
import { GROUPS, TOOLS } from "./tools.js";

const pad = (n) => String(n).padStart(2, "0");

/** Cryptography Center landing page: every tool, grouped by family — set as a table of contents. */
export default function CryptoHome() {
  return (
    <div className="page crypto-home">
      <header className="page-header">
        <div className="running-head">
          <span className="kicker">Section 04 · Protect</span>
          <span className="kicker">{TOOLS.length} instruments · Labs 04–06, 11</span>
        </div>
        <h1 className="page-title"><span className="reveal"><span>Cryptography Center</span></span></h1>
        <p className="page-standfirst">
          Encrypt, decrypt and see every step — from the classical ciphers of Labs 04–06 to the AES, RSA and
          signatures that protect the internet today (Lab 11).
        </p>
      </header>

      <Link to="/crypto/compare" className="compare-banner spot">
        <span className="compare-kicker">Benchmark</span>
        <strong>Compare all ciphers</strong>
        <span className="compare-sub">Live speed test on 1 KB and the key space of every tool.</span>
        <ArrowRight size={28} aria-hidden="true" className="banner-arrow" />
      </Link>

      <div className="toc">
        {GROUPS.map((group, gi) => (
          <section key={group.id} className="tool-group" aria-labelledby={`group-${group.id}`}>
            <div className="toc-head">
              <span className="toc-n" aria-hidden="true">{pad(gi + 1)}</span>
              <h2 id={`group-${group.id}`}>{group.title}</h2>
              <p>{group.blurb}</p>
            </div>
            <ul className="toc-tools">
              {TOOLS.filter((tool) => tool.group === group.id).map(({ path, title, lab, secure, icon: Icon, description }) => (
                <li key={path}>
                  <Link to={`/crypto/${path}`} className="tool-row">
                    <Icon size={18} className="tool-row-icon" aria-hidden="true" />
                    <span className="tool-row-main">
                      <span className="tool-row-title">{title}</span>
                      <span className="tool-row-desc">{description}</span>
                    </span>
                    <span className="tool-row-meta">
                      <span className="badge">Lab {pad(lab)}</span>
                      <span className={`tag ${secure ? "tag-secure" : "tag-educational"}`}>{secure ? "Secure" : "Educational"}</span>
                    </span>
                    <ArrowUpRight size={18} className="tool-row-go" aria-hidden="true" />
                  </Link>
                </li>
              ))}
            </ul>
          </section>
        ))}
      </div>
    </div>
  );
}
