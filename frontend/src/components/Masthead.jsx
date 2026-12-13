import { useCallback, useEffect, useState } from "react";
import { Link, NavLink, useLocation } from "react-router-dom";
import { LogIn, LogOut, Search } from "lucide-react";
import { useAuth } from "../auth/AuthContext.jsx";
import { SECTIONS, findSection } from "../sections.js";
import { getHealth } from "../services/api.js";
import CommandMenu from "./CommandMenu.jsx";
import IndexMenu from "./IndexMenu.jsx";

const HEALTH_POLL_MS = 15000;
const STATUS_LABELS = { checking: "Checking API…", online: "API online", offline: "Not connected" };
const IS_MAC = typeof navigator !== "undefined" && /Mac|iPhone|iPad/.test(navigator.platform);

/** Poll /api/health and return "checking", "online" or "offline". */
function useApiStatus() {
  const [status, setStatus] = useState("checking");
  useEffect(() => {
    let controller;
    async function check() {
      controller?.abort();
      controller = new AbortController();
      try {
        const health = await getHealth({ signal: controller.signal });
        setStatus(health.status === "ok" ? "online" : "offline");
      } catch (err) {
        if (err.name !== "AbortError") setStatus("offline");
      }
    }
    check();
    const timer = setInterval(check, HEALTH_POLL_MS);
    return () => {
      clearInterval(timer);
      controller?.abort();
    };
  }, []);
  return status;
}

/** Open the command menu with ⌘K / Ctrl+K from anywhere. */
function useCommandMenu() {
  const [open, setOpen] = useState(false);
  useEffect(() => {
    function onKey(event) {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setOpen((o) => !o);
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  return [open, setOpen];
}

/** Where you are: the section label, "Sign in" on /login, "Page not found" otherwise. */
export function locationLabel(pathname) {
  return findSection(pathname)?.label ?? (pathname === "/login" ? "Sign in" : "Page not found");
}

/**
 * The masthead: wordmark, issue line (current location), API status, ⌘K search, account and the Index.
 * Below it on wide screens, a section strip gives one-click access to all nine sections.
 */
export default function Masthead() {
  const { pathname } = useLocation();
  const section = findSection(pathname);
  const sectionNo = section ? SECTIONS.indexOf(section) + 1 : null;
  const status = useApiStatus();
  const { user, signOut } = useAuth();
  const [menuOpen, setMenuOpen] = useCommandMenu();
  const [indexOpen, setIndexOpen] = useState(false);
  const closeIndex = useCallback(() => setIndexOpen(false), []);
  const searchFromIndex = useCallback(() => { setIndexOpen(false); setMenuOpen(true); }, [setMenuOpen]);

  return (
    <>
      <header className="masthead">
        <div className="masthead-row">
          <Link to="/" className="wordmark" aria-label="PhishGuard AI — Overview">
            PhishGuard<sup>AI</sup>
          </Link>

          <p className="issue-line" aria-live="polite">
            <span className="issue-no">{sectionNo ? `No. ${String(sectionNo).padStart(2, "0")}` : "—"}</span>
            <span className="breadcrumb-current">{locationLabel(pathname)}</span>
          </p>

          <div className="masthead-tools">
            <div className={`status-pill ${status}`} role="status" aria-live="polite">
              <span className="status-dot" aria-hidden="true" />
              <span className="status-text">{STATUS_LABELS[status]}</span>
            </div>
            <button type="button" className="search-trigger" onClick={() => setMenuOpen(true)}
                    aria-label="Search pages and tools" aria-keyshortcuts="Control+K Meta+K">
              <Search size={14} aria-hidden="true" />
              <span className="search-word">Search</span>
              <kbd>{IS_MAC ? "⌘" : "Ctrl"} K</kbd>
            </button>
            {user ? (
              <div className="user-chip">
                <span className="avatar" aria-hidden="true">{user.username.slice(0, 2)}</span>
                <span className="user-name" data-testid="signed-in-user">{user.username}</span>
                <button type="button" className="icon-btn" onClick={signOut} aria-label="Sign out">
                  <LogOut size={14} aria-hidden="true" />
                </button>
              </div>
            ) : (
              <Link to="/login" className="masthead-link">
                <LogIn size={14} aria-hidden="true" /> Sign in
              </Link>
            )}
            <button type="button" className="index-trigger" onClick={() => setIndexOpen(true)}
                    aria-expanded={indexOpen} aria-controls="site-index">
              Index <span className="index-count">({String(SECTIONS.length).padStart(2, "0")})</span>
            </button>
          </div>
        </div>

        <nav className="section-strip" aria-label="Sections">
          {SECTIONS.map(({ path, label }, i) => (
            <NavLink key={path} to={path} end={path === "/"} className="strip-link">
              <span className="strip-no" aria-hidden="true">{String(i + 1).padStart(2, "0")}</span>
              {label}
            </NavLink>
          ))}
        </nav>
      </header>

      <IndexMenu open={indexOpen} onClose={closeIndex} status={STATUS_LABELS[status]} onSearch={searchFromIndex} />
      <CommandMenu open={menuOpen} onClose={() => setMenuOpen(false)} />
    </>
  );
}
