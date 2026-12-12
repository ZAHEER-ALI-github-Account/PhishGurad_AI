import { useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { useNavigate } from "react-router-dom";
import { ChartColumn, CornerDownLeft, ImageIcon, KeyRound, Search, ShieldAlert } from "lucide-react";
import { SECTIONS } from "../sections.js";
import { TOOLS } from "../pages/crypto/tools.js";

/** Every page you can jump to: the sections, the crypto tools and the Digital Security labs. */
const ITEMS = [
  ...SECTIONS.map(({ path, label, icon, description }) => ({ path, label, icon, hint: description })),
  { path: "/crypto/compare", label: "Compare all ciphers", icon: ChartColumn, hint: "Live speed test and key spaces." },
  ...TOOLS.map(({ path, title, icon, description }) => ({ path: `/crypto/${path}`, label: title, icon, hint: description })),
  { path: "/digital/password", label: "Password security", icon: KeyRound, hint: "Strength analyser and hashing demo." },
  { path: "/digital/threats", label: "Threat library", icon: ShieldAlert, hint: "Common threats and a vulnerability checklist." },
  { path: "/digital/stego", label: "Steganography", icon: ImageIcon, hint: "Hide and reveal text in a PNG." },
];

/** ⌘K / Ctrl+K quick navigation. `open` and `onClose` come from the topbar trigger. */
export default function CommandMenu({ open, onClose }) {
  const navigate = useNavigate();
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const input = useRef(null);

  const results = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return ITEMS;
    // Title matches first, then matches in the description.
    const inTitle = ITEMS.filter((item) => item.label.toLowerCase().includes(q));
    const inHint = ITEMS.filter((item) => !inTitle.includes(item) && item.hint.toLowerCase().includes(q));
    return [...inTitle, ...inHint];
  }, [query]);

  useEffect(() => {
    if (open) {
      setQuery("");
      setActive(0);
      input.current?.focus();
    }
  }, [open]);

  useEffect(() => setActive(0), [query]);

  if (!open) return null;

  function go(item) {
    onClose();
    navigate(item.path);
  }

  function onKeyDown(event) {
    if (event.key === "Escape") onClose();
    else if (event.key === "ArrowDown") {
      event.preventDefault();
      setActive((i) => Math.min(i + 1, results.length - 1));
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      setActive((i) => Math.max(i - 1, 0));
    } else if (event.key === "Enter" && results[active]) {
      go(results[active]);
    }
  }

  // Rendered into <body>: the topbar's backdrop-filter would otherwise trap this fixed overlay.
  return createPortal(
    <div className="command-overlay" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="command-panel" role="dialog" aria-modal="true" aria-label="Go to page" onKeyDown={onKeyDown}>
        <div className="command-search">
          <Search size={18} aria-hidden="true" />
          <input ref={input} type="text" value={query} onChange={(e) => setQuery(e.target.value)}
                 placeholder="Search pages and tools…" aria-label="Search pages and tools"
                 role="combobox" aria-expanded="true" aria-controls="command-list"
                 aria-activedescendant={results[active] ? `command-${active}` : undefined} />
          <kbd>Esc</kbd>
        </div>
        {results.length === 0 ? (
          <p className="command-empty">Nothing matches “{query}”.</p>
        ) : (
          <ul className="command-list" id="command-list" role="listbox">
            {results.map((item, i) => {
              const Icon = item.icon;
              return (
                <li key={item.path} id={`command-${i}`} role="option" aria-selected={i === active}
                    className="command-item" onMouseEnter={() => setActive(i)} onClick={() => go(item)}>
                  <Icon size={16} className="icon-tile" aria-hidden="true" />
                  <span className="command-item-text">
                    <strong>{item.label}</strong>
                    <span>{item.hint}</span>
                  </span>
                  {i === active && <CornerDownLeft size={14} aria-hidden="true" />}
                </li>
              );
            })}
          </ul>
        )}
        <div className="command-foot">
          <span><kbd>↑</kbd> <kbd>↓</kbd> to move</span>
          <span><kbd>Enter</kbd> to open</span>
        </div>
      </div>
    </div>,
    document.body,
  );
}
