import { useEffect, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { ChevronRight, LogIn, LogOut, Search } from "lucide-react";
import { useAuth } from "../auth/AuthContext.jsx";
import { findSection } from "../sections.js";
import { getHealth } from "../services/api.js";
import CommandMenu from "./CommandMenu.jsx";

const HEALTH_POLL_MS = 15000;

const STATUS_LABELS = {
  checking: "Checking API…",
  online: "API online",
  offline: "Not connected",
};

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

const IS_MAC = typeof navigator !== "undefined" && /Mac|iPhone|iPad/.test(navigator.platform);

/** Top bar: where you are, quick search, whether the backend API is reachable, and the account. */
export default function Topbar() {
  const { pathname } = useLocation();
  const section = findSection(pathname);
  const status = useApiStatus();
  const { user, signOut } = useAuth();
  const [menuOpen, setMenuOpen] = useCommandMenu();

  return (
    <header className="topbar">
      <div className="breadcrumb">
        <span className="breadcrumb-root muted">PhishGuard AI</span>
        <ChevronRight size={14} className="breadcrumb-root muted" aria-hidden="true" />
        <span className="breadcrumb-current">{section?.label ?? (pathname === "/login" ? "Sign in" : "Page not found")}</span>
      </div>
      <div className="topbar-right">
        <button type="button" className="search-trigger" onClick={() => setMenuOpen(true)}
                aria-label="Search pages and tools" aria-keyshortcuts="Control+K Meta+K">
          <Search size={16} aria-hidden="true" />
          <span>Search…</span>
          <kbd>{IS_MAC ? "⌘" : "Ctrl"} K</kbd>
        </button>
        <div className={`status-pill ${status}`} role="status" aria-live="polite">
          <span className="status-dot" aria-hidden="true" />
          {STATUS_LABELS[status]}
        </div>
        {user ? (
          <div className="user-chip">
            <span className="avatar" aria-hidden="true">{user.username.slice(0, 2)}</span>
            <span className="user-name" data-testid="signed-in-user">{user.username}</span>
            <button type="button" className="btn btn-ghost btn-sm" onClick={signOut} aria-label="Sign out">
              <LogOut size={14} aria-hidden="true" />
            </button>
          </div>
        ) : (
          <Link to="/login" className="btn btn-sm">
            <LogIn size={14} aria-hidden="true" /> Sign in
          </Link>
        )}
      </div>
      <CommandMenu open={menuOpen} onClose={() => setMenuOpen(false)} />
    </header>
  );
}
