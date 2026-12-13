/** VALID / INVALID (or MATCH / NO MATCH) as a full-width verdict slab with a colour wipe. */
export default function VerdictBadge({ valid, validText = "VALID", invalidText = "INVALID", detail }) {
  if (valid === null || valid === undefined) return null;
  const word = valid ? validText : invalidText;
  return (
    <div className={`verdict ${valid ? "valid" : "invalid"}`} role="status" aria-live="polite" data-testid="verdict">
      <strong className="verdict-word"><span className="reveal"><span>{word}<span aria-hidden="true">.</span></span></span></strong>
      {detail && <p>{detail}</p>}
    </div>
  );
}
