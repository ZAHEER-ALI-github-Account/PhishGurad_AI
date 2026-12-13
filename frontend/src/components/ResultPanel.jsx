import { AlertTriangle } from "lucide-react";
import CopyButton from "./CopyButton.jsx";

/**
 * The instrument readout: the output text with a Copy button and optional
 * extra `actions` (e.g. "Send to decrypt"), an error strip, or a shimmer
 * skeleton while working. `hint` is a small line under the output.
 */
export default function ResultPanel({ label = "Output", value, error, loading, hint, actions, testId = "output" }) {
  if (loading) {
    return (
      <div className="result result-loading" aria-live="polite" aria-busy="true">
        <span className="result-label">Working…</span>
        <span className="skeleton" style={{ width: "92%" }} />
        <span className="skeleton" style={{ width: "64%" }} />
      </div>
    );
  }
  if (error) {
    return (
      <div className="result result-error" role="alert">
        <AlertTriangle size={18} aria-hidden="true" />
        <span>{error}</span>
      </div>
    );
  }
  if (value === undefined || value === null) return null;

  return (
    <div className="result" aria-live="polite">
      <div className="result-header">
        <span className="result-label">{label}</span>
        <div className="result-actions">
          {actions}
          <CopyButton text={value} />
        </div>
      </div>
      <pre className="result-value" data-testid={testId}>
        {value === "" ? <span className="muted">(empty)</span> : value}
      </pre>
      {hint && <p className="result-hint">{hint}</p>}
    </div>
  );
}
