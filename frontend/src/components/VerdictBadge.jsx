import { CircleCheck, CircleX } from "lucide-react";

/** Big green VALID / red INVALID badge for signature and HMAC checks. */
export default function VerdictBadge({ valid, validText = "VALID", invalidText = "INVALID", detail }) {
  if (valid === null || valid === undefined) return null;
  const Icon = valid ? CircleCheck : CircleX;
  return (
    <div className={`verdict ${valid ? "valid" : "invalid"}`} role="status" aria-live="polite" data-testid="verdict">
      <Icon size={34} aria-hidden="true" />
      <div>
        <strong>{valid ? validText : invalidText}</strong>
        {detail && <p>{detail}</p>}
      </div>
    </div>
  );
}
