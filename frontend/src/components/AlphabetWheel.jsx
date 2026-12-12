const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";

/**
 * Caesar cipher wheel: the outer ring is the plain alphabet, the inner ring
 * the cipher alphabet turned by `shift`. Letters in `highlight` (the letters
 * of the input text) are marked on both rings.
 */
export default function AlphabetWheel({ shift = 0, highlight = "", size = 280 }) {
  const k = ((Number(shift) % 26) + 26) % 26;
  const used = new Set(highlight.toUpperCase());
  const centre = size / 2;
  const outerR = centre - 18;
  const innerR = centre - 54;

  const point = (index, radius) => {
    const angle = (index / 26) * 2 * Math.PI - Math.PI / 2;
    return [centre + radius * Math.cos(angle), centre + radius * Math.sin(angle)];
  };

  return (
    <svg className="alphabet-wheel" viewBox={`0 0 ${size} ${size}`} width={size} height={size}
         role="img" aria-label={`Caesar wheel with shift ${k}: A becomes ${ALPHABET[k]}`}>
      <circle cx={centre} cy={centre} r={outerR} className="wheel-ring outer" />
      <circle cx={centre} cy={centre} r={innerR} className="wheel-ring inner" />
      <circle cx={centre} cy={centre} r={innerR - 16} className="wheel-hub" />
      {[...ALPHABET].map((plain, i) => {
        const cipher = ALPHABET[(i + k) % 26];
        const [ox, oy] = point(i, outerR);
        const [ix, iy] = point(i, innerR);
        const active = used.has(plain);
        return (
          <g key={plain} className={active ? "wheel-letter active" : "wheel-letter"}>
            <text x={ox} y={oy} className="plain">{plain}</text>
            <text x={ix} y={iy} className="cipher">{cipher}</text>
          </g>
        );
      })}
      <text x={centre} y={centre - 6} className="wheel-label">shift</text>
      <text x={centre} y={centre + 16} className="wheel-shift">+{k}</text>
    </svg>
  );
}
