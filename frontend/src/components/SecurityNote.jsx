import { ShieldAlert, ShieldCheck } from "lucide-react";

/**
 * The security verdict for a tool. `level` is "educational" (amber, not secure)
 * or "secure" (green); when left out it is read from the note's wording.
 */
export default function SecurityNote({ note, level }) {
  if (!note) return null;
  const educational = level ? level !== "secure" : /not secure|broken|not encryption/i.test(note);
  const Icon = educational ? ShieldAlert : ShieldCheck;
  return (
    <div className={`security-note ${educational ? "warn" : "ok"}`} role="note">
      <Icon size={20} aria-hidden="true" />
      <div>
        <strong>{educational ? "Educational — not secure" : "Secure"}</strong>
        <p>{note}</p>
      </div>
    </div>
  );
}
