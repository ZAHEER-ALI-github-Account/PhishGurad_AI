import { StepData } from "../../components/CipherStepper.jsx";
import CipherPage, { findStep } from "./CipherPage.jsx";

const VALID_A = [1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25];

function numberOrBlank(value) {
  return value === "" ? "" : Number(value);
}

function InverseWorking({ result }) {
  const working = findStep(result, "Modular inverse");
  const formula = findStep(result, "Formula")?.data?.formula;
  if (!working) return <p className="muted">Run the cipher to see a⁻¹ worked out with the extended Euclidean algorithm.</p>;
  return (
    <div className="affine-visual">
      {formula && <p className="formula">{formula}</p>}
      <p>{working.detail}</p>
      <p className="muted small">Each row keeps r ≡ a·x (mod 26); the next row is "row before last − q × last row".</p>
      <StepData data={working.data.table} />
    </div>
  );
}

export default function Affine() {
  return (
    <CipherPage
      cipher="affine"
      title="Affine cipher"
      lab={4}
      intro="E(x) = (a·x + b) mod 26 and D(y) = a⁻¹·(y − b) mod 26. a must share no factor with 26, or the cipher cannot be undone."
      sample="AFFINE CIPHER"
      defaultKey={{ a: 5, b: 8 }}
      renderKeyFields={(key, setKey) => (
        <>
          <label className="field">
            <span className="field-label">a (multiplier)</span>
            <input type="number" value={key.a} list="affine-a" className="input-narrow" aria-label="a"
                   onChange={(e) => setKey({ ...key, a: numberOrBlank(e.target.value) })} />
            <datalist id="affine-a">{VALID_A.map((a) => <option key={a} value={a} />)}</datalist>
            <span className="field-help">Valid: {VALID_A.join(", ")} — try 13 to see why.</span>
          </label>
          <label className="field">
            <span className="field-label">b (shift, 0–25)</span>
            <input type="number" min="0" max="25" value={key.b} className="input-narrow" aria-label="b"
                   onChange={(e) => setKey({ ...key, b: numberOrBlank(e.target.value) })} />
          </label>
        </>
      )}
      widgetTitle="Modular inverse"
      renderWidget={({ result }) => <InverseWorking result={result} />}
    />
  );
}
