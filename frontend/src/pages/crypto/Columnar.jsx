import CipherPage, { findStep } from "./CipherPage.jsx";

const MAX_ROWS = 30;

/** The key word over its reading order, then the grid of characters. */
function ColumnarGrid({ result }) {
  const grid = (findStep(result, "Fill the grid row by row") ?? findStep(result, "Read the grid row by row"))?.data;
  if (!grid) return <p className="muted">Run the cipher to see the grid.</p>;
  return (
    <>
      <div className="table-wrap">
        <table className="columnar-grid">
          <thead>
            <tr>{[...grid.key].map((letter, i) => <th key={i}>{letter}</th>)}</tr>
            <tr className="ranks">{grid.ranks.map((rank, i) => <th key={i}>{rank}</th>)}</tr>
          </thead>
          <tbody>
            {grid.rows.slice(0, MAX_ROWS).map((row, r) => (
              <tr key={r}>{row.map((ch, c) => <td key={c}>{ch === " " ? "␣" : ch}</td>)}</tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="muted small">
        Numbers = reading order of the columns (alphabetical by key letter).
        {grid.rows.length > MAX_ROWS && ` Showing ${MAX_ROWS} of ${grid.rows.length} rows.`}
      </p>
    </>
  );
}

export default function Columnar() {
  return (
    <CipherPage
      cipher="columnar"
      title="Columnar transposition"
      lab={4}
      intro="Write the message in rows under the key word (padding the last row with X), then read the columns in alphabetical order of the key letters."
      sample="WE ARE DISCOVERED FLEE AT ONCE"
      defaultKey={{ key: "ZEBRAS" }}
      renderKeyFields={(key, setKey) => (
        <label className="field">
          <span className="field-label">Key word (2+ letters)</span>
          <input type="text" value={key.key} maxLength={100} onChange={(e) => setKey({ key: e.target.value })}
                 aria-label="Key word" spellCheck={false} />
        </label>
      )}
      widgetTitle="Grid"
      renderWidget={({ result }) => <ColumnarGrid result={result} />}
    />
  );
}
