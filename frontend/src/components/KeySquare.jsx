const RULE_TEXT = {
  row: "Same row → take the letter to the right (left when decrypting).",
  column: "Same column → take the letter below (above when decrypting).",
  rectangle: "Rectangle → each letter keeps its row and takes the other letter's column.",
};

/**
 * The 5×5 Playfair key square. `highlight` = { pair, result, rule } marks the
 * two input letters (cyan) and the two letters they become (green).
 */
export default function KeySquare({ square, highlight }) {
  if (!square) return null;
  const source = new Set(highlight?.pair ?? "");
  const target = new Set(highlight?.result ?? "");

  return (
    <figure className="key-square-figure">
      <div className="key-square" role="grid" aria-label="Playfair key square">
        {square.map((row, r) => (
          <div key={r} className="key-square-row" role="row">
            {row.map((letter) => {
              const classes = ["key-cell"];
              if (source.has(letter)) classes.push("source");
              if (target.has(letter)) classes.push("target");
              return (
                <span key={letter} role="gridcell" className={classes.join(" ")}
                      aria-label={`${letter}${source.has(letter) ? ", input" : ""}${target.has(letter) ? ", output" : ""}`}>
                  {letter}
                </span>
              );
            })}
          </div>
        ))}
      </div>
      {highlight && (
        <figcaption>
          <span className="pair-flow">
            <span className="tag source">{highlight.pair}</span> → <span className="tag target">{highlight.result}</span>
          </span>
          <span className="muted">{RULE_TEXT[highlight.rule]}</span>
        </figcaption>
      )}
    </figure>
  );
}
