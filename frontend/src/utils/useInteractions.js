import { useEffect } from "react";

/**
 * App-wide pointer effects, attached once with event delegation:
 *  - cursor spotlight: any `.card` / `.spot` gets --mx / --my set to the pointer position
 *  - magnetic primary buttons: `.btn-primary` / `.magnetic` lean towards the pointer
 * Skipped entirely for coarse pointers (touch) and prefers-reduced-motion.
 */
export default function useInteractions() {
  useEffect(() => {
    const fine = window.matchMedia?.("(pointer: fine)").matches;
    const reduced = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    if (!fine || reduced) return undefined;

    let magnet = null;
    let frame = 0;

    function onMove(event) {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => {
        const spot = event.target.closest?.(".card, .spot");
        if (spot) {
          const r = spot.getBoundingClientRect();
          spot.style.setProperty("--mx", `${event.clientX - r.left}px`);
          spot.style.setProperty("--my", `${event.clientY - r.top}px`);
        }
        const button = event.target.closest?.(".btn-primary:not(:disabled), .magnetic");
        if (magnet && magnet !== button) magnet.style.transform = "";
        magnet = button;
        if (button) {
          const r = button.getBoundingClientRect();
          const dx = (event.clientX - r.left - r.width / 2) * 0.22;
          const dy = (event.clientY - r.top - r.height / 2) * 0.32;
          button.style.transform = `translate(${dx}px, ${dy}px)`;
        }
      });
    }
    function onLeave() {
      if (magnet) magnet.style.transform = "";
      magnet = null;
    }
    window.addEventListener("pointermove", onMove, { passive: true });
    document.addEventListener("pointerleave", onLeave);
    return () => {
      cancelAnimationFrame(frame);
      window.removeEventListener("pointermove", onMove);
      document.removeEventListener("pointerleave", onLeave);
    };
  }, []);
}
