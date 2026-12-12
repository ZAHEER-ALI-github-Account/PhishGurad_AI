import { Link } from "react-router-dom";
import { ArrowLeft } from "lucide-react";

const CRYPTO_CENTER = { to: "/crypto", label: "Cryptography Center" };

/** Page header for a tool: back link, title, lab badge and security tag. */
export default function ToolHeader({ title, lab, secure = false, intro, back = CRYPTO_CENTER }) {
  return (
    <header className="tool-header">
      <Link to={back.to} className="back-link">
        <ArrowLeft size={14} aria-hidden="true" /> {back.label}
      </Link>
      <div className="tool-title-row">
        <h1>{title}</h1>
        <span className="badge">Lab {String(lab).padStart(2, "0")}</span>
        <span className={`tag ${secure ? "tag-secure" : "tag-educational"}`}>{secure ? "Secure" : "Educational"}</span>
      </div>
      {intro && <p className="muted tool-intro">{intro}</p>}
    </header>
  );
}
