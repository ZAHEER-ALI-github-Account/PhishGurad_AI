import { useEffect, useRef } from "react";
import { createPortal } from "react-dom";
import { NavLink, useLocation } from "react-router-dom";
import { Search, X } from "lucide-react";
import { SECTIONS, findSection } from "../sections.js";

/** The four groups of the nine sections. Every section appears in exactly one group. */
const GROUPS = [
  { label: "Monitor", paths: ["/"] },
  { label: "Detect", paths: ["/scanner", "/email-url"] },
  { label: "Protect", paths: ["/crypto", "/network", "/digital"] },
  { label: "Govern", paths: ["/risk", "/reports", "/settings"] },
];

/** Full-screen index of the nine sections — the main navigation on small screens. */
export default function IndexMenu({ open, onClose, status, onSearch }) {
  const { pathname } = useLocation();
  const current = findSection(pathname);
  const panel = useRef(null);
  const opener = useRef(null);

  // Close when the route changes (a link was followed).
  useEffect(() => { onClose(); }, [pathname]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (!open) return undefined;
    opener.current = document.activeElement;
    document.body.style.overflow = "hidden";
    panel.current?.querySelector("a, button")?.focus();
    function onKey(event) {
      if (event.key === "Escape") onClose();
      if (event.key === "Tab") {
        // Keep focus inside the index while it is open.
        const items = [...panel.current.querySelectorAll("a, button")];
        const first = items[0];
        const last = items[items.length - 1];
        if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
        else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
      }
    }
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
      document.body.style.overflow = "";
      opener.current?.focus?.();
    };
  }, [open, onClose]);

  if (!open) return null;
  return createPortal(
    <div className="site-index" id="site-index" role="dialog" aria-modal="true" aria-label="Index" ref={panel}>
      <div className="site-index-top">
        <span className="kicker">Index — nine sections</span>
        <div className="site-index-actions">
          <button type="button" className="masthead-link" onClick={onSearch}><Search size={14} aria-hidden="true" /> Search<span className="search-all-word">&nbsp;all tools</span></button>
          <button type="button" className="masthead-link" onClick={onClose}>Close <X size={14} aria-hidden="true" /></button>
        </div>
      </div>
      <div className="site-index-body">
        {GROUPS.map((group) => (
          <section key={group.label} className="index-group">
            <h2 className="kicker">{group.label}</h2>
            <ol>
              {group.paths.map((path) => {
                const i = SECTIONS.findIndex((s) => s.path === path);
                const { label, description } = SECTIONS[i];
                return (
                  <li key={path}>
                    <NavLink to={path} end={path === "/"} className="index-link">
                      <span className="index-no">{String(i + 1).padStart(2, "0")}</span>
                      <span className="index-label">{label}</span>
                      <span className="index-desc">{current?.path === path ? "You are here" : description}</span>
                    </NavLink>
                  </li>
                );
              })}
            </ol>
          </section>
        ))}
      </div>
      <p className="site-index-foot">
        <span>{status}</span>
        <span>SMIU · BS Artificial Intelligence · Information Security Lab</span>
      </p>
    </div>,
    document.body,
  );
}
