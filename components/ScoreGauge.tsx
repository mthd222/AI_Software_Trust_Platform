import type { Verdict } from "@/lib/engine/types";

const VERDICT_COLOR: Record<Verdict, string> = {
  cleared: "var(--status-good)",
  hold: "var(--status-warning)",
  no_go: "var(--status-critical)",
};

/**
 * Radial trust-score gauge. Pure SVG, 270° arc, colored by verdict status
 * (status color is always accompanied by the verdict text label next to it).
 */
export function ScoreGauge({ score, verdict }: { score: number; verdict: Verdict }) {
  const size = 210;
  const stroke = 14;
  const r = (size - stroke) / 2;
  const c = size / 2;
  const arcSpan = 270; // degrees
  const startAngle = 135;
  const circumference = 2 * Math.PI * r;
  const arcLen = (arcSpan / 360) * circumference;
  const valueLen = (Math.max(0, Math.min(100, score)) / 100) * arcLen;
  const color = VERDICT_COLOR[verdict];

  return (
    <svg
      width={size}
      height={size}
      viewBox={`0 0 ${size} ${size}`}
      role="img"
      aria-label={`Trust score ${score} out of 100`}
    >
      <g transform={`rotate(${startAngle} ${c} ${c})`}>
        <circle
          cx={c} cy={c} r={r} fill="none"
          stroke="var(--line)" strokeWidth={stroke} strokeLinecap="round"
          strokeDasharray={`${arcLen} ${circumference}`}
        />
        <circle
          cx={c} cy={c} r={r} fill="none"
          stroke={color} strokeWidth={stroke} strokeLinecap="round"
          strokeDasharray={`${valueLen} ${circumference}`}
          style={{ filter: `drop-shadow(0 0 8px ${color})` }}
        />
      </g>
      <text
        x={c} y={c - 4} textAnchor="middle"
        fontSize="52" fontWeight="800" fill="var(--ink)"
        fontFamily="var(--mono)"
      >
        {score}
      </text>
      <text
        x={c} y={c + 26} textAnchor="middle"
        fontSize="12" fill="var(--ink-muted)" fontFamily="var(--mono)" letterSpacing="2"
      >
        TRUST SCORE
      </text>
    </svg>
  );
}
