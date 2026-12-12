/**
 * Panel used everywhere in the app.
 *
 * Props: title, icon (a lucide-react component, shown in a tinted icon tile), eyebrow (small
 * uppercase label above the title), badge (short text shown at the top right), className, children.
 */
export default function Card({ title, icon: Icon, eyebrow, badge, className = "", children }) {
  return (
    <section className={`card ${className}`.trim()}>
      {(title || Icon || badge || eyebrow) && (
        <header className="card-header">
          {Icon && <Icon size={18} className="card-icon" aria-hidden="true" />}
          {(title || eyebrow) && (
            <div className="card-heading">
              {eyebrow && <span className="eyebrow">{eyebrow}</span>}
              {title && <h3 className="card-title">{title}</h3>}
            </div>
          )}
          {badge && <span className="badge">{badge}</span>}
        </header>
      )}
      {children}
    </section>
  );
}
