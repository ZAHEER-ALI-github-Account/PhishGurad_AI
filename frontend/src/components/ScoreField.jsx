import { useEffect, useRef } from "react";

/**
 * Overview hero: the security score drawn as a field of particles that assemble into the digits.
 * The lit share of the glyph (filled bottom-up, in the band colour) equals the score; the cursor
 * scatters the particles and they spring back. Lazy-loaded; pauses when off-screen.
 * The caller renders the plain-text numeral as the static fallback and for screen readers.
 */
export default function ScoreField({ score, color, onReady }) {
  const canvas = useRef(null);

  useEffect(() => {
    const el = canvas.current;
    const ctx = el.getContext("2d");
    let frame = 0;
    let running = true;
    let visible = true;
    let particles = [];
    let width = 0;
    let height = 0;
    const pointer = { x: -9999, y: -9999 };
    const ink = getComputedStyle(document.documentElement).getPropertyValue("--ink").trim() || "#f2f2ec";
    const dim = getComputedStyle(document.documentElement).getPropertyValue("--rule-2").trim() || "#46463f";
    const lit = getComputedStyle(document.documentElement).getPropertyValue(color.replace(/^var\((.*)\)$/, "$1")).trim() || color;

    function build() {
      const rect = el.getBoundingClientRect();
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = rect.width;
      height = rect.height;
      el.width = width * dpr;
      el.height = height * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      // Draw the digits off-screen, then sample their pixels on a grid.
      const off = document.createElement("canvas");
      off.width = Math.ceil(width);
      off.height = Math.ceil(height);
      const o = off.getContext("2d");
      const text = String(score);
      // Same metrics as the CSS numeral (line-height 0.76), so the field sits exactly on the text.
      let size = height / 0.76;
      o.font = `600 ${size}px "Clash Display"`;
      const measured = o.measureText(text).width;
      if (measured > width * 0.98) size *= (width * 0.98) / measured;
      o.font = `600 ${size}px "Clash Display"`;
      o.textBaseline = "alphabetic";
      o.fillStyle = "#fff";
      o.letterSpacing = `${-0.06 * size}px`;
      const baseline = height / 2 + size * 0.35;
      o.fillText(text, 0, baseline);
      const data = o.getImageData(0, 0, off.width, off.height).data;

      const gap = Math.max(4, Math.round(width / 150));
      let minY = Infinity;
      let maxY = -Infinity;
      const points = [];
      for (let y = 0; y < off.height; y += gap) {
        for (let x = 0; x < off.width; x += gap) {
          if (data[(y * off.width + x) * 4 + 3] > 128) {
            points.push([x, y]);
            if (y < minY) minY = y;
            if (y > maxY) maxY = y;
          }
        }
      }
      // Bottom-up fill level: the lit share of the glyph's height equals the score.
      const fillY = maxY - ((maxY - minY) * Math.max(0, Math.min(score, 100))) / 100;
      const old = particles;
      particles = points.map(([x, y], i) => {
        const prev = old[i];
        return {
          x: prev ? prev.x : Math.random() * width,
          y: prev ? prev.y : height + Math.random() * height * 0.6,
          tx: x, ty: y, vx: 0, vy: 0,
          lit: y >= fillY,
          r: gap * 0.36,
          delay: prev ? 0 : (x / width) * 22 + Math.random() * 18,
        };
      });
      onReady?.();
    }

    function tick() {
      if (!running) return;
      frame = requestAnimationFrame(tick);
      if (!visible) return;
      ctx.clearRect(0, 0, width, height);
      const radius = 70;
      for (const p of particles) {
        if (p.delay > 0) { p.delay -= 1; continue; }
        const dx = p.x - pointer.x;
        const dy = p.y - pointer.y;
        const d2 = dx * dx + dy * dy;
        if (d2 < radius * radius) {
          const f = (1 - Math.sqrt(d2) / radius) * 2.4;
          p.vx += (dx / (Math.sqrt(d2) + 0.01)) * f;
          p.vy += (dy / (Math.sqrt(d2) + 0.01)) * f;
        }
        p.vx += (p.tx - p.x) * 0.06;
        p.vy += (p.ty - p.y) * 0.06;
        p.vx *= 0.78;
        p.vy *= 0.78;
        p.x += p.vx;
        p.y += p.vy;
      }
      // Two passes keep fillStyle changes to two per frame.
      ctx.fillStyle = dim;
      for (const p of particles) if (!p.lit && p.delay <= 0) ctx.fillRect(p.x - p.r, p.y - p.r, p.r * 2, p.r * 2);
      ctx.fillStyle = lit || ink;
      for (const p of particles) if (p.lit && p.delay <= 0) ctx.fillRect(p.x - p.r, p.y - p.r, p.r * 2, p.r * 2);
    }

    function onMove(event) {
      const rect = el.getBoundingClientRect();
      pointer.x = event.clientX - rect.left;
      pointer.y = event.clientY - rect.top;
    }
    function onLeave() { pointer.x = -9999; pointer.y = -9999; }

    const observer = new IntersectionObserver(([entry]) => { visible = entry.isIntersecting; });
    observer.observe(el);
    const resize = new ResizeObserver(() => build());

    document.fonts.load('600 100px "Clash Display"').finally(() => {
      if (!running) return;
      build();
      resize.observe(el);
      tick();
    });
    el.addEventListener("pointermove", onMove);
    el.addEventListener("pointerleave", onLeave);
    return () => {
      running = false;
      cancelAnimationFrame(frame);
      observer.disconnect();
      resize.disconnect();
      el.removeEventListener("pointermove", onMove);
      el.removeEventListener("pointerleave", onLeave);
    };
  }, [score, color, onReady]);

  return <canvas ref={canvas} className="score-field" aria-hidden="true" />;
}
