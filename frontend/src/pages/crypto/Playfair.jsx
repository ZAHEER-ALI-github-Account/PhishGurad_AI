import KeySquare from "../../components/KeySquare.jsx";
import CipherPage, { findStep } from "./CipherPage.jsx";

function PlayfairVisual({ result, activeStep, setActiveStep }) {
  const square = findStep(result, "Key square")?.data;
  if (!square) return <p className="muted">Run the cipher to build the 5×5 key square.</p>;

  // Steps that describe one digraph carry data.pair; the stepper and the chips share the selection.
  const pairSteps = result.steps
    .map((step, index) => ({ index, data: step.data }))
    .filter(({ data }) => data && typeof data === "object" && "pair" in data);
  const selected = pairSteps.find((p) => p.index === activeStep) ?? pairSteps[0];

  return (
    <div className="playfair-visual">
      <KeySquare square={square}
                 highlight={selected && { pair: selected.data.pair, result: selected.data.result, rule: selected.data.rule }} />
      <div>
        <p className="muted small">Pick a pair to see where it sits in the square and which rule applies:</p>
        <div className="chips" role="listbox" aria-label="Letter pairs">
          {pairSteps.map(({ index, data }) => (
            <button key={index} type="button" role="option" aria-selected={selected?.index === index}
                    className={`chip chip-button ${selected?.index === index ? "active" : ""}`}
                    onClick={() => setActiveStep(index)}>
              {data.pair} → {data.result}
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}

export default function Playfair() {
  return (
    <CipherPage
      cipher="playfair"
      title="Playfair cipher"
      lab={6}
      intro="Letters are encrypted in pairs using a 5×5 key square (J is merged into I). Same row → right, same column → below, otherwise swap the rectangle's corners."
      sample="INSTRUMENTS"
      defaultKey={{ key: "MONARCHY" }}
      renderKeyFields={(key, setKey) => (
        <label className="field">
          <span className="field-label">Key word</span>
          <input type="text" value={key.key} maxLength={100} onChange={(e) => setKey({ key: e.target.value })}
                 aria-label="Key word" spellCheck={false} />
        </label>
      )}
      widgetTitle="Key square"
      renderWidget={(props) => <PlayfairVisual {...props} />}
    />
  );
}
