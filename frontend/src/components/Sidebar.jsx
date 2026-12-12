import { NavLink } from "react-router-dom";
import { ShieldCheck } from "lucide-react";
import { SECTIONS } from "../sections.js";

/** Sidebar groups, by section path. Every section in SECTIONS appears in exactly one group. */
const GROUPS = [
  { label: "Monitor", paths: ["/"] },
  { label: "Detect", paths: ["/scanner", "/email-url"] },
  { label: "Protect", paths: ["/crypto", "/network", "/digital"] },
  { label: "Govern", paths: ["/risk", "/reports", "/settings"] },
];

const BY_PATH = Object.fromEntries(SECTIONS.map((section) => [section.path, section]));

/** Left navigation with the 9 sections of PhishGuard AI, in four labelled groups. */
export default function Sidebar() {
  return (
    <aside className="sidebar">
      <div className="brand">
        <span className="brand-mark" aria-hidden="true">
          <ShieldCheck size={22} className="brand-icon" />
        </span>
        <span className="brand-name">
          <span>
            PhishGuard <strong>AI</strong>
          </span>
          <small>Security Lab</small>
        </span>
      </div>

      <nav className="nav" aria-label="Main">
        {GROUPS.map((group) => (
          <div key={group.label} className="nav-group">
            <p className="nav-group-label">{group.label}</p>
            {group.paths.map((path) => {
              const { label, icon: Icon } = BY_PATH[path];
              return (
                // NavLink adds the "active" class to the link for the current page.
                <NavLink key={path} to={path} end={path === "/"} className="nav-link" title={label}>
                  <Icon size={18} aria-hidden="true" />
                  <span className="nav-label">{label}</span>
                </NavLink>
              );
            })}
          </div>
        ))}
      </nav>

      <p className="sidebar-footer">
        SMIU · BS Artificial Intelligence
        <br />
        Information Security Lab
      </p>
    </aside>
  );
}
