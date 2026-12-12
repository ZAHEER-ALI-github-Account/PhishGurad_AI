import { useState } from "react";
import { Crosshair, ListOrdered, Wand2 } from "lucide-react";
import AlphabetWheel from "../../components/AlphabetWheel.jsx";
import Card from "../../components/Card.jsx";
import ResultPanel from "../../components/ResultPanel.jsx";
import { cryptoApi } from "../../services/api.js";
import CipherPage from "./CipherPage.jsx";

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";

// "Meet me near the old library…" encrypted with shift 11.
const ATTACK_SAMPLE =
  "Xppe xp yplc esp zwo wtmclcj lqepc esp pilx lyo mctyr esp pyncjaepo cpazce lmzfe " +
  "esp dpnfctej lfote zq esp defopye azcelw.";

function ShiftField({ value, onChange }) {
  return (
    <div className="field">
      <span className="field-label">Shift k</span>
      <div className="inline-controls">
        <input type="range" min="1" max="25" value={value} onChange={(e) => onChange(Number(e.target.value))}
               aria-label="Shift slider" />
        <input type="number" min="1" max="25" value={value} className="input-narrow"
               onChange={(e) => onChange(e.target.value === "" ? "" : Number(e.target.value))} aria-label="Shift" />
      </div>
    </div>
  );
}

/** Plain alphabet above the shifted alphabet; letters used in the text are marked. */
function AlphabetRows({ shift, highlight }) {
  const k = ((Number(shift) % 26) + 26) % 26;
  const used = new Set(highlight.toUpperCase());
  const shifted = ALPHABET.slice(k) + ALPHABET.slice(0, k);
  return (
    <div className="table-wrap">
      <table className="alphabet-rows">
        <tbody>
          <tr>
            <th scope="row">Plain</th>
            {[...ALPHABET].map((ch) => <td key={ch} className={used.has(ch) ? "used" : ""}>{ch}</td>)}
          </tr>
          <tr>
            <th scope="row">Cipher</th>
            {[...shifted].map((ch, i) => <td key={i} className={used.has(ALPHABET[i]) ? "used" : ""}>{ch}</td>)}
          </tr>
        </tbody>
      </table>
    </div>
  );
}

function CaesarAttack() {
  const [text, setText] = useState(ATTACK_SAMPLE);
  const [rows, setRows] = useState(null);
  const [crack, setCrack] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(null);

  async function attack(kind) {
    setLoading(kind);
    setError(null);
    try {
      if (kind === "brute") setRows((await cryptoApi.caesarBruteforce(text)).results);
      else setCrack(await cryptoApi.caesarCrack(text));
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(null);
    }
  }

  const confidence = crack ? Math.round(crack.confidence * 100) : 0;
  return (
    <>
      <Card title="Attack a Caesar ciphertext" icon={Crosshair}>
        <p className="muted">
          There are only 25 possible keys, so an attacker can try them all — or let normal English letter
          frequencies pick the right one automatically (chi-squared: lower = more English-like).
        </p>
        <label className="field">
          <span className="field-label">Ciphertext</span>
          <textarea value={text} onChange={(e) => setText(e.target.value)} rows={3} spellCheck={false}
                    aria-label="Ciphertext to attack" />
        </label>
        <div className="form-actions">
          <button type="button" className="btn" disabled={loading !== null} onClick={() => attack("brute")}>
            <ListOrdered size={16} aria-hidden="true" /> Brute force all 25 shifts
          </button>
          <button type="button" className="btn btn-primary" disabled={loading !== null} onClick={() => attack("crack")}>
            <Wand2 size={16} aria-hidden="true" /> Auto-crack (frequency analysis)
          </button>
        </div>
      </Card>

      <ResultPanel error={error} loading={loading !== null} />

      {crack && !loading && (
        <Card title="Auto-crack result" className="crack-result">
          <div className="crack-facts">
            <div><span className="muted small">Shift found</span><strong className="figure">{crack.shift}</strong></div>
            <div className="meter-block">
              <span className="muted small">Confidence {confidence}%</span>
              <div className="meter" role="meter" aria-valuemin={0} aria-valuemax={100} aria-valuenow={confidence}
                   aria-label="Crack confidence">
                <div className="meter-fill" style={{ width: `${confidence}%` }} />
              </div>
            </div>
          </div>
          <pre className="result-value" data-testid="cracked">{crack.plaintext}</pre>
        </Card>
      )}

      {rows && !loading && (
        <Card title="All 25 shifts, most English-like first">
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr><th>Rank</th><th>Shift</th><th>χ² score</th><th>Decrypted text</th></tr>
              </thead>
              <tbody>
                {rows.map((row, i) => (
                  <tr key={row.shift} className={i === 0 ? "best-row" : ""}>
                    <td>{i + 1}</td>
                    <td>{row.shift}</td>
                    <td className="num">{row.score.toFixed(1)}</td>
                    <td className="truncate">{row.text.slice(0, 90)}{row.text.length > 90 ? "…" : ""}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </>
  );
}

export default function Caesar() {
  return (
    <CipherPage
      cipher="caesar"
      title="Caesar cipher"
      lab={5}
      intro="Every letter moves k places along the alphabet: E(x) = (x + k) mod 26, D(x) = (x − k) mod 26."
      sample="Hello, World!"
      defaultKey={{ shift: 3 }}
      renderKeyFields={(key, setKey) => <ShiftField value={key.shift} onChange={(shift) => setKey({ shift })} />}
      widgetTitle="Cipher wheel"
      renderWidget={({ keyParams, text }) => (
        <div className="caesar-visual">
          <AlphabetWheel shift={keyParams.shift || 0} highlight={text} />
          <AlphabetRows shift={keyParams.shift || 0} highlight={text} />
        </div>
      )}
      extraTabs={[{ value: "attack", label: "Attack", render: () => <CaesarAttack /> }]}
    />
  );
}
