import { useState } from "react";
import { ArrowDownUp, Play } from "lucide-react";
import Card from "../../components/Card.jsx";
import CipherStepper from "../../components/CipherStepper.jsx";
import ModeToggle from "../../components/ModeToggle.jsx";
import ResultPanel from "../../components/ResultPanel.jsx";
import SecurityNote from "../../components/SecurityNote.jsx";
import ToolHeader from "../../components/ToolHeader.jsx";
import { cryptoApi, MAX_TEXT } from "../../services/api.js";

/** Find a step of a cipher result by its title. */
export function findStep(result, title) {
  return result?.steps?.find((step) => step.title === title);
}

const DEFAULT_NOTE = "Classical ciphers are for learning only. Educational — not secure.";

/**
 * Shared layout for every classical cipher page:
 * Encrypt/Decrypt toggle → input + key controls → Run → output (Copy, Send to
 * decrypt) → collapsible steps → visual widget → security note.
 *
 * Props:
 *   cipher, title, lab, intro  — which API cipher and how to describe it
 *   sample                     — starting text
 *   defaultKey                 — starting key parameters, e.g. { shift: 3 }
 *   renderKeyFields(key, setKey) — the key controls (optional)
 *   renderWidget({ result, keyParams, text, activeStep, setActiveStep }) — the visual (optional)
 *   widgetTitle                — heading for the visual
 *   extraTabs                  — [{ value, label, render }] shown next to "Cipher" (e.g. Caesar's Attack)
 */
export default function CipherPage({
  cipher, title, lab, intro, sample, defaultKey = {}, renderKeyFields, renderWidget,
  widgetTitle = "Visual", extraTabs = [],
}) {
  const [tab, setTab] = useState("cipher");
  const [mode, setMode] = useState("encrypt");
  const [text, setText] = useState(sample);
  const [keyParams, setKeyParams] = useState(defaultKey);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);
  const [activeStep, setActiveStep] = useState(0);

  const tooLong = text.length > MAX_TEXT;

  async function run(runMode = mode, runText = text) {
    setLoading(true);
    setError(null);
    try {
      const data = await cryptoApi.classical(cipher, runMode, { text: runText, ...keyParams });
      setResult(data);
      setActiveStep(0);
    } catch (err) {
      setResult(null);
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  /** Move the output into the input, flip the mode and run again. */
  function sendToOtherMode() {
    const next = mode === "encrypt" ? "decrypt" : "encrypt";
    const output = result.output;
    setMode(next);
    setText(output);
    run(next, output);
  }

  function changeMode(next) {
    setMode(next);
    setResult(null);
    setError(null);
  }

  const cleaned = findStep(result, "Result")?.data?.cleaned;
  const otherMode = mode === "encrypt" ? "decrypt" : "encrypt";
  const tabs = [{ value: "cipher", label: "Encrypt / Decrypt" }, ...extraTabs];

  return (
    <div className="page">
      <ToolHeader title={title} lab={lab} intro={intro} />

      {extraTabs.length > 0 && <ModeToggle value={tab} onChange={setTab} options={tabs} label="View" />}

      {tab !== "cipher" ? (
        extraTabs.find((t) => t.value === tab)?.render()
      ) : (
        <>
          <Card>
            <form
              className="form"
              onSubmit={(event) => {
                event.preventDefault();
                run();
              }}
            >
              <ModeToggle value={mode} onChange={changeMode} />
              <label className="field">
                <span className="field-label">
                  {mode === "encrypt" ? "Plaintext" : "Ciphertext"}
                  <span className={`counter ${tooLong ? "over" : ""}`}>{text.length} / {MAX_TEXT}</span>
                </span>
                <textarea
                  value={text}
                  onChange={(e) => setText(e.target.value)}
                  rows={4}
                  spellCheck={false}
                  aria-label="Input text"
                />
              </label>
              {renderKeyFields && <div className="key-fields">{renderKeyFields(keyParams, setKeyParams)}</div>}
              <div className="form-actions">
                <button type="submit" className="btn btn-primary" disabled={loading || tooLong}>
                  <Play size={16} aria-hidden="true" /> Run {mode}
                </button>
                {tooLong && <span className="field-error">Text is limited to {MAX_TEXT} characters.</span>}
              </div>
            </form>
          </Card>

          <ResultPanel
            label={mode === "encrypt" ? "Ciphertext" : "Plaintext"}
            value={result?.output}
            error={error}
            loading={loading}
            hint={cleaned !== undefined && cleaned !== result?.output
              ? `Best guess without the filler/padding letters: ${cleaned}` : undefined}
            actions={result && (
              <button type="button" className="btn btn-ghost btn-sm" onClick={sendToOtherMode}>
                <ArrowDownUp size={14} aria-hidden="true" /> Send to {otherMode}
              </button>
            )}
          />

          {result && (
            <CipherStepper steps={result.steps} active={activeStep} onSelect={setActiveStep} />
          )}

          {renderWidget && (
            <Card title={widgetTitle} className="widget-card">
              {renderWidget({ result, keyParams, text, activeStep, setActiveStep })}
            </Card>
          )}

          <SecurityNote note={result?.security_note ?? DEFAULT_NOTE} level="educational" />
        </>
      )}
    </div>
  );
}
