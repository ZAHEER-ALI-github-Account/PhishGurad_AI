import { useState } from "react";
import { ArrowDownUp, Play, TriangleAlert } from "lucide-react";
import { Instrument, Stage } from "../../components/Instrument.jsx";
import ModeToggle from "../../components/ModeToggle.jsx";
import ResultPanel from "../../components/ResultPanel.jsx";
import ToolHeader from "../../components/ToolHeader.jsx";
import { cryptoApi, MAX_TEXT } from "../../services/api.js";

const NOTE = "Encoding is NOT encryption — anyone can reverse it without a key.";

const DIRECTIONS = [
  { value: "encode", label: "Encode" },
  { value: "decode", label: "Decode" },
];
const FORMATS = [
  { value: "base64", label: "Base64" },
  { value: "hex", label: "Hex" },
  { value: "binary", label: "Binary" },
];
const HOW = {
  base64: "Every 3 bytes (24 bits) become 4 characters from A–Z, a–z, 0–9, + and /. '=' pads the end.",
  hex: "Every byte becomes two hexadecimal digits, 00 to ff.",
  binary: "Every byte becomes 8 bits, written as 0s and 1s.",
};

const GROUP = { base64: [3, 4], hex: [1, 2], binary: [1, 8] };
const MAX_GROUPS = 14;
const hexByte = (b) => b.toString(16).padStart(2, "0");

/** Step 1 of every format: each character becomes its UTF-8 bytes. */
function CharBytes({ text }) {
  const chars = [...text].slice(0, 18);
  return (
    <ol className="char-bytes" aria-label="UTF-8 bytes per character">
      {chars.map((ch, i) => {
        const bytes = new TextEncoder().encode(ch);
        return (
          <li key={i} className={bytes.length > 1 ? "multi" : ""}>
            <span className="cb-char">{ch === " " ? "␣" : ch}</span>
            <span className="cb-bytes">{[...bytes].map(hexByte).join(" ")}</span>
            <span className="cb-n">{bytes.length} B</span>
          </li>
        );
      })}
      {[...text].length > chars.length && <li className="cb-more">+{[...text].length - chars.length} more</li>}
    </ol>
  );
}

/** Step 2: the bytes regrouped into the format's characters, aligned with the server's real output. */
function EncodingMap({ plain, encoded, fmt }) {
  const [byteGroup, charGroup] = GROUP[fmt];
  const bytes = [...new TextEncoder().encode(plain)];
  const chars = encoded.replace(/\s+/g, "");
  const groups = [];
  for (let i = 0; i * byteGroup < bytes.length && groups.length < MAX_GROUPS; i += 1) {
    groups.push({ bytes: bytes.slice(i * byteGroup, (i + 1) * byteGroup), out: chars.slice(i * charGroup, (i + 1) * charGroup) });
  }
  const total = Math.ceil(bytes.length / byteGroup);
  return (
    <figure className="enc-map">
      <div className="enc-groups">
        {groups.map((g, i) => (
          <div key={i} className="enc-group" style={{ "--i": i }}>
            <span className="enc-in">{g.bytes.map(hexByte).join(" ")}</span>
            <span className="enc-arrow" aria-hidden="true">↓</span>
            <span className="enc-out">{g.out}</span>
          </div>
        ))}
      </div>
      <figcaption>
        {bytes.length} bytes → {chars.length} characters
        {total > groups.length ? ` · first ${groups.length} of ${total} groups shown` : ""}
      </figcaption>
    </figure>
  );
}

export default function Encoding() {
  const [mode, setMode] = useState("encode");
  const [fmt, setFmt] = useState("base64");
  const [text, setText] = useState("Hello, سلام 🔐");
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  const tooLong = mode === "encode" && text.length > MAX_TEXT;

  async function run(runMode = mode, input = text) {
    setLoading(true);
    setError(null);
    try {
      const data = runMode === "encode" ? await cryptoApi.encode(fmt, input) : await cryptoApi.decode(fmt, input);
      setResult(data);
    } catch (err) {
      setResult(null);
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  function sendBack() {
    const next = mode === "encode" ? "decode" : "encode";
    const output = result.output;
    setMode(next);
    setText(output);
    run(next, output);
  }

  const reset = (setter) => (value) => {
    setter(value);
    setResult(null);
    setError(null);
  };

  return (
    <div className="page">
      <ToolHeader title="Encoding: Base64 · Hex · Binary" lab={4}
                  intro="Encoding changes how bytes are written so they can travel through email, URLs or JSON. Text is turned into bytes with UTF-8 first, so any language works." />

      <div className="callout callout-warn" role="note">
        <TriangleAlert size={20} aria-hidden="true" />
        <p><strong>{NOTE}</strong> There is no key, so it gives no secrecy at all.</p>
      </div>

      <Instrument>
        <Stage n={1} label="Input">
          <form className="form" onSubmit={(e) => { e.preventDefault(); run(); }}>
            <div className="inline-controls wrap">
              <ModeToggle value={mode} onChange={reset(setMode)} options={DIRECTIONS} label="Direction" />
              <ModeToggle value={fmt} onChange={reset(setFmt)} options={FORMATS} label="Format" />
            </div>
            <label className="field">
              <span className="field-label">
                {mode === "encode" ? "Text" : `${FORMATS.find((f) => f.value === fmt).label} data`}
                {mode === "encode" && <span className={`counter ${tooLong ? "over" : ""}`}>{text.length} / {MAX_TEXT}</span>}
              </span>
              <textarea value={text} onChange={(e) => setText(e.target.value)} rows={4} spellCheck={false}
                        aria-label="Input text" className="instrument-text short" />
            </label>
            <p className="field-help">{HOW[fmt]}</p>
            <div className="form-actions">
              <button type="submit" className="btn btn-primary" disabled={loading || tooLong}>
                <Play size={16} aria-hidden="true" /> {mode === "encode" ? "Encode" : "Decode"}
              </button>
            </div>
          </form>
        </Stage>

        <Stage n={2} label="Bytes → characters">
          <div className="enc-step"><span className="enc-step-k">1 · Text → UTF-8 bytes</span>
            {(mode === "encode" ? text : result?.output) ? <CharBytes text={mode === "encode" ? text : result.output} />
              : <p className="stage-empty">Decode the data to see the bytes it carries.</p>}
          </div>
          <div className="enc-step"><span className="enc-step-k">2 · Bytes → {FORMATS.find((f) => f.value === fmt).label}</span>
            {result ? (
              <EncodingMap fmt={fmt} plain={mode === "encode" ? text : result.output}
                           encoded={mode === "encode" ? result.output : text} />
            ) : (
              <p className="stage-empty">{HOW[fmt]} Run it to see the groups line up.</p>
            )}
          </div>
        </Stage>

        <Stage n={3} label="Output" className="stage-output">
          {!result && !error && !loading && <p className="stage-empty">The {mode === "encode" ? "encoded data" : "decoded text"} appears here.</p>}
          <ResultPanel
            label={mode === "encode" ? `${fmt} output` : "Decoded text"}
            value={result?.output}
            error={error}
            loading={loading}
            actions={result && (
              <button type="button" className="btn btn-ghost btn-sm" onClick={sendBack}>
                <ArrowDownUp size={14} aria-hidden="true" /> Send to {mode === "encode" ? "decode" : "encode"}
              </button>
            )}
            hint={result ? result.note : undefined}
          />
        </Stage>
      </Instrument>
    </div>
  );
}
