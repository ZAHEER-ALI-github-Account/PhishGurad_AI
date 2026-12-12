import { useId } from "react";
import { ShieldAlert, ShieldCheck, ShieldX } from "lucide-react";
import useCountUp from "../utils/useCountUp.js";

/** Severity band for a 0–100 score: colour, label and icon always travel together. */
export function scoreBand(score) {
  if (score >= 80) return { level: "good", label: "Good", Icon: ShieldCheck };
  if (score >= 50) return { level: "warning", label: "Fair", Icon: ShieldAlert };
  return { level: "critical", label: "At risk", Icon: ShieldX };
}

/** Circular meter for the security score: gradient stroke with a glow, big centred number. */
export default function ScoreRing({ score, size = 168, stroke = 14 }) {
  const { level, label, Icon } = scoreBand(score);
  const gradientId = `score-gradient-${useId().replace(/:/g, "")}`;
  const shown = useCountUp(score, 1100);
  const centre = size / 2;
  const radius = (size - stroke) / 2;
  const circumference = 2 * Math.PI * radius;
  const filled = (circumference * Math.max(0, Math.min(score, 100))) / 100;

  return (
    <figure className={`score-ring score-${level}`}>
      <svg viewBox={`0 0 ${size} ${size}`} width={size} height={size} role="img"
           aria-label={`Security score ${score} out of 100: ${label}`}>
        <defs>
          <linearGradient id={gradientId} x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" className="score-stop-b" />
            <stop offset="100%" className="score-stop-a" />
          </linearGradient>
        </defs>
        <circle className="score-track" cx={centre} cy={centre} r={radius} strokeWidth={stroke} />
        {score > 0 && (
          <circle className="score-fill" cx={centre} cy={centre} r={radius} strokeWidth={stroke}
                  stroke={`url(#${gradientId})`}
                  strokeDasharray={`${filled} ${circumference}`} strokeLinecap="round"
                  transform={`rotate(-90 ${centre} ${centre})`} />
        )}
        {/* The visible number counts up; the test id keeps the real score for checks. */}
        <text className="score-value" x={centre} y={centre - 8} aria-hidden="true">{shown}</text>
        <text className="score-max" x={centre} y={centre + 30}>/ 100</text>
        <text data-testid="score" x={-9999} y={-9999} aria-hidden="true">{score}</text>
      </svg>
      <figcaption className="score-band">
        <Icon size={16} aria-hidden="true" /> {label}
      </figcaption>
    </figure>
  );
}
