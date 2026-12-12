const MAX_COLUMNS = 60;

/**
 * Rail Fence zig-zag: one row per rail, one column per character.
 * `grid` comes from the cipher's "Zig-zag grid" step (null = empty cell).
 */
export default function RailGrid({ grid }) {
  if (!grid || grid.length === 0) return null;
  const columns = grid[0].length;
  const shown = Math.min(columns, MAX_COLUMNS);

  return (
    <div className="rail-grid-figure">
      <div className="table-wrap">
        <table className="rail-grid" aria-label="Rail Fence zig-zag grid">
          <tbody>
            {grid.map((row, r) => (
              <tr key={r}>
                <th scope="row">Rail {r + 1}</th>
                {row.slice(0, shown).map((cell, c) => (
                  <td key={c} className={cell === null ? "empty" : "filled"}>
                    {cell === null ? "·" : cell === " " ? "␣" : cell}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {columns > shown && <p className="muted small">Showing the first {shown} of {columns} characters.</p>}
    </div>
  );
}
