import { Link } from "react-router-dom";
import { ArrowLeft } from "lucide-react";

const CRYPTO_CENTER = { to: "/crypto", label: "Cryptography Center" };

/** Tool page masthead: running head (back link · Lab NN · Secure/Educational), giant title, standfirst. */
export default function ToolHeader({ title, lab, secure = false, intro, back = CRYPTO_CENTER }) {
  return (
    <header className="tool-header">
      <div className="running-head">
        <Link to={back.to} className="back-link">
          <ArrowLeft size={14} aria-hidden="true" /> {back.label}
        </Link>
        <span className="running-meta">
          <span className="badge">Lab {String(lab).padStart(2, "0")}</span>
          <span className={`tag ${secure ? "tag-secure" : "tag-educational"}`}>{secure ? "Secure" : "Educational"}</span>
        </span>
      </div>
      <h1 className="tool-title"><span className="reveal"><span>{title}</span></span></h1>
      {intro && <p className="tool-intro">{intro}</p>}
    </header>
  );
}
