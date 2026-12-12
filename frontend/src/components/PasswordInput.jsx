import { useState } from "react";
import { Eye, EyeOff } from "lucide-react";

/** Password field with a show/hide toggle. The value lives only in React state (never in storage). */
export default function PasswordInput({ value, onChange, label = "Password", help }) {
  const [visible, setVisible] = useState(false);
  return (
    <label className="field">
      <span className="field-label">{label}</span>
      <div className="inline-controls">
        <input type={visible ? "text" : "password"} value={value} onChange={(e) => onChange(e.target.value)}
               autoComplete="new-password" aria-label={label} />
        <button type="button" className="btn btn-ghost btn-sm" onClick={() => setVisible(!visible)}
                aria-label={visible ? `Hide ${label.toLowerCase()}` : `Show ${label.toLowerCase()}`}>
          {visible ? <EyeOff size={14} aria-hidden="true" /> : <Eye size={14} aria-hidden="true" />}
        </button>
      </div>
      {help && <span className="field-help">{help}</span>}
    </label>
  );
}
