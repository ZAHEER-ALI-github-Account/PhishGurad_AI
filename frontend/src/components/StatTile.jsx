import useCountUp from "../utils/useCountUp.js";

const compact = new Intl.NumberFormat(undefined, { notation: "compact", maximumFractionDigits: 1 });
const grouped = new Intl.NumberFormat();

/** 1284 → "1,284"; 12 900 → "12.9K". */
function formatValue(value) {
  return value >= 10000 ? compact.format(value) : grouped.format(value);
}

/**
 * One headline number: label, value, an optional status chip and hint. A value of null
 * means the feature behind it is not built yet — shown as "—", never as 0.
 * `chip` is { label, tone } with tone good | warning | critical | info (or none for neutral).
 */
export default function StatTile({ id, label, value, hint, icon: Icon, chip, className = "" }) {
  const missing = value === null || value === undefined;
  const shown = useCountUp(missing ? null : value);
  return (
    <div className={`stat-tile ${missing ? "stat-missing" : ""} ${className}`.trim()}>
      <div className="stat-head">
        {Icon && <Icon size={16} className="icon-tile stat-icon" aria-hidden="true" />}
        <span className="stat-label">{label}</span>
      </div>
      <strong className="stat-value">
        {/* Screen readers and tests read the real value; the counting digits are decoration. */}
        <span className="sr-only" data-testid={id ? `stat-${id}` : undefined}>{missing ? "—" : formatValue(value)}</span>
        <span aria-hidden="true">{missing ? "—" : formatValue(shown)}</span>
      </strong>
      {(chip || hint) && (
        <div className="stat-foot">
          {chip && <span className={`chip-status ${chip.tone ?? ""}`.trim()}>{chip.label}</span>}
          {hint && <p className="stat-hint">{hint}</p>}
        </div>
      )}
    </div>
  );
}
