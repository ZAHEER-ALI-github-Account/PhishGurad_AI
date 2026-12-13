/**
 * An editorial section: a hard rule, a kicker line (icon · eyebrow · badge) and a display title.
 * A title that starts with a step number ("2. Encrypt with the public key") gets a large numeral,
 * so multi-step tools read as a numbered procedure.
 *
 * Props: title, icon (lucide component), eyebrow, badge, className, children.
 */
export default function Card({ title, icon: Icon, eyebrow, badge, className = "", children }) {
  const step = typeof title === "string" ? /^(\d+)\.\s+(.*)$/.exec(title) : null;
  const hasKicker = Icon || eyebrow || badge;
  return (
    <section className={`card ${step ? "card-step" : ""} ${className}`.trim()}>
      {(title || hasKicker) && (
        <header className="card-header">
          {hasKicker && (
            <div className="card-kicker">
              {Icon && <Icon size={14} className="card-icon" aria-hidden="true" />}
              {eyebrow && <span className="eyebrow">{eyebrow}</span>}
              {badge && <span className="badge">{badge}</span>}
            </div>
          )}
          {title && (
            <h3 className="card-title">
              {step ? (
                <>
                  <span className="card-step-n" aria-hidden="true">{step[1].padStart(2, "0")}</span>
                  <span className="sr-only">{step[1]}. </span>
                  {step[2]}
                </>
              ) : title}
            </h3>
          )}
        </header>
      )}
      {children}
    </section>
  );
}
