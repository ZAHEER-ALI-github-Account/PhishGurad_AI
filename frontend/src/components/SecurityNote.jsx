import { ShieldAlert, ShieldCheck } from "lucide-react";

/**
 * The security verdict for a tool, set as a margin note. `level` is "educational"
 * (amber, not secure) or "secure" (accent); when left out it is read from the note's wording.
 */
export default function SecurityNote({ note, level }) {
  if (!note) return null;
  const educational = level ? level !== "secure" : /not secure|broken|not encryption/i.test(note);
  const Icon = educational ? ShieldAlert : ShieldCheck;
  return (
    <aside className={`security-note ${educational ? "warn" : "ok"}`} role="note">
      <span className="security-note-head">
        <Icon size={16} aria-hidden="true" />
        <strong>{educational ? "Educational — not secure" : "Secure"}</strong>
      </span>
      <p>{note}</p>
    </aside>
  );
}
