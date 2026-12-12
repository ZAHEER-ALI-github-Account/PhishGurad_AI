import CipherPage, { findStep } from "./CipherPage.jsx";

const MAX_LETTERS = 40;

/** Plain / key / shift / cipher, one column per letter. */
function ShiftTable({ result }) {
  const rows = findStep(result, "Letter table")?.data;
  if (!rows) return <p className="muted">Run the cipher to see the shift applied to every letter.</p>;
  const shown = rows.slice(0, MAX_LETTERS);
  const line = (label, key) => (
    <tr>
      <th scope="row">{label}</th>
      {shown.map((row, i) => <td key={i}>{row[key]}</td>)}
    </tr>
  );
  return (
    <>
      <div className="table-wrap">
        <table className="shift-table">
          <tbody>
            {line("Plain", "plain")}
            {line("Key", "key")}
            {line("Shift", "shift")}
            {line("Cipher", "cipher")}
          </tbody>
        </table>
      </div>
      {rows.length > MAX_LETTERS && <p className="muted small">Showing the first {MAX_LETTERS} of {rows.length} letters.</p>}
    </>
  );
}

export default function Vigenere() {
  return (
    <CipherPage
      cipher="vigenere"
      title="Vigenère cipher"
      lab={4}
      intro="Each key letter is its own Caesar shift (A = 0 … Z = 25), repeated along the message: C = (P + K) mod 26."
      sample="ATTACK AT DAWN"
      defaultKey={{ key: "LEMON" }}
      renderKeyFields={(key, setKey) => (
        <label className="field">
          <span className="field-label">Key word (letters only)</span>
          <input type="text" value={key.key} maxLength={100} onChange={(e) => setKey({ key: e.target.value })}
                 aria-label="Key word" spellCheck={false} />
        </label>
      )}
      widgetTitle="Shift table"
      renderWidget={({ result }) => <ShiftTable result={result} />}
    />
  );
}
