import { useState } from "react";
import { ArrowDownUp, Play, TriangleAlert } from "lucide-react";
import Card from "../../components/Card.jsx";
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

      <Card>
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
                      aria-label="Input text" />
          </label>
          <p className="field-help">{HOW[fmt]}</p>
          <div className="form-actions">
            <button type="submit" className="btn btn-primary" disabled={loading || tooLong}>
              <Play size={16} aria-hidden="true" /> {mode === "encode" ? "Encode" : "Decode"}
            </button>
          </div>
        </form>
      </Card>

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
    </div>
  );
}
