import { useId } from "react";

/**
 * The lab-instrument frame shared by every tool page: numbered stages
 * (01 Input → 02 Transformation → 03 Output), each with a sticky label column.
 */
export function Instrument({ children }) {
  return <div className="instrument">{children}</div>;
}

export function Stage({ n, label, children, className = "" }) {
  const id = useId();
  return (
    <section className={`stage ${className}`.trim()} aria-labelledby={id}>
      <h2 className="stage-label" id={id}>
        <span className="stage-n" aria-hidden="true">{String(n).padStart(2, "0")}</span> {label}
      </h2>
      <div className="stage-body">{children}</div>
    </section>
  );
}

/**
 * The algorithm's pipeline, left to right. Each node: { k: name, v: value, note }.
 * `v` is only ever a real value from the input or the server's answer — null shows a dash.
 * `lit` marks the nodes that have run (they turn the accent colour).
 */
export function Flow({ nodes, label, lit = false }) {
  return (
    <ol className={`flow ${lit ? "lit" : ""}`} aria-label={label}>
      {nodes.map((node, i) => (
        <li key={node.k} className={`flow-node ${node.tone ?? ""}`} style={{ "--i": i }}>
          <span className="flow-k">{node.k}</span>
          <strong className="flow-v">{node.v ?? "—"}</strong>
          {node.note && <span className="flow-note">{node.note}</span>}
        </li>
      ))}
    </ol>
  );
}

/** Decode Base64 to bytes; null if it is not valid Base64. */
export function base64Bytes(text) {
  try {
    const raw = atob(String(text).trim());
    return Uint8Array.from(raw, (ch) => ch.charCodeAt(0));
  } catch {
    return null;
  }
}

const hex = (bytes) => [...bytes].map((b) => b.toString(16).padStart(2, "0")).join(" ");

/**
 * A real byte layout, drawn to scale: `fields` = [{ name, size }] with one field
 * of size null taking the remainder. Each field shows its length and its actual bytes.
 */
export function ByteMap({ bytes, fields, label }) {
  const fixed = fields.reduce((sum, f) => sum + (f.size ?? 0), 0);
  const rest = Math.max(0, bytes.length - fixed);
  let offset = 0;
  const parts = fields.map((f) => {
    const size = f.size ?? rest;
    const part = { ...f, size, slice: bytes.slice(offset, offset + size) };
    offset += size;
    return part;
  });
  return (
    <figure className="byte-map">
      <div className="byte-bar" role="img" aria-label={`${label}: ${parts.map((p) => `${p.name} ${p.size} bytes`).join(", ")}`}>
        {parts.map((p) => (
          <span key={p.name} className={`byte-seg seg-${p.tone ?? "plain"}`} style={{ flexGrow: Math.max(p.size, 1) }} />
        ))}
      </div>
      <dl className="byte-fields">
        {parts.map((p) => (
          <div key={p.name} className={`byte-field seg-${p.tone ?? "plain"}`}>
            <dt><span className="byte-swatch" aria-hidden="true" />{p.name}</dt>
            <dd className="byte-size">{p.size} B</dd>
            <dd className="byte-hex">{hex(p.slice.slice(0, 24))}{p.size > 24 ? " …" : ""}</dd>
          </div>
        ))}
      </dl>
      <figcaption>{bytes.length} bytes in total — {label}</figcaption>
    </figure>
  );
}
