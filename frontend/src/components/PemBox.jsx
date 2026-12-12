import { Download } from "lucide-react";
import CopyButton from "./CopyButton.jsx";
import { saveText } from "../utils/download.js";

/** A read-only PEM key with Copy and Download buttons. Private keys get a warning. */
export default function PemBox({ label, pem, filename, isPrivate = false }) {
  if (!pem) return null;
  return (
    <div className={`pem-box ${isPrivate ? "private" : ""}`}>
      <div className="result-header">
        <span className="result-label">{label}</span>
        <div className="result-actions">
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => saveText(pem, filename)}>
            <Download size={14} aria-hidden="true" /> Download
          </button>
          <CopyButton text={pem} />
        </div>
      </div>
      <textarea className="pem" value={pem} readOnly rows={isPrivate ? 8 : 6} spellCheck={false}
                aria-label={label} />
      {isPrivate && (
        <p className="pem-warning">
          Keep this private key secret. It is shown only once — the server does not store it, and this page
          keeps it only in memory until you leave.
        </p>
      )}
    </div>
  );
}
