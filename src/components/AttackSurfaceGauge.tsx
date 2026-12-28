interface AttackSurfaceGaugeProps {
  score: number;
  grade: 'Critical' | 'High' | 'Moderate' | 'Low';
  size?: number;
}

export function AttackSurfaceGauge({ score, grade, size = 188 }: AttackSurfaceGaugeProps) {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const strokeWidth = 14;
  const radius = (size - strokeWidth) / 2;
  const circumference = Math.PI * radius; // semicircle
  const offset = circumference - (clamped / 100) * circumference;

  const strokeColor =
    clamped >= 75
      ? '#f43f5e' // rose-500
      : clamped >= 55
        ? '#f59e0b' // amber-500
        : clamped >= 35
          ? '#38bdf8' // sky-400
          : '#10b981'; // emerald-500

  const gradeTextColor =
    clamped >= 75
      ? 'text-rose-400'
      : clamped >= 55
        ? 'text-amber-300'
        : clamped >= 35
          ? 'text-cyan-300'
          : 'text-emerald-300';

  const cx = size / 2;
  const cy = size / 2 + 6;
  const startX = cx - radius;
  const endX = cx + radius;
  const arcPath = `M ${startX} ${cy} A ${radius} ${radius} 0 0 1 ${endX} ${cy}`;

  return (
    <div className="flex flex-col items-center justify-center">
      <svg
        width={size}
        height={size * 0.62}
        viewBox={`0 0 ${size} ${size * 0.62}`}
        role="img"
        aria-label={`Attack Surface Risk Score ${clamped} out of 100, ${grade}`}
      >
        <path
          d={arcPath}
          fill="none"
          stroke="#162845"
          strokeWidth={strokeWidth}
          strokeLinecap="round"
        />
        <path
          d={arcPath}
          fill="none"
          stroke={strokeColor}
          strokeWidth={strokeWidth}
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          style={{ transition: 'stroke-dashoffset 600ms cubic-bezier(0.22, 1, 0.36, 1)' }}
        />
        <text
          x={cx}
          y={cy - 18}
          textAnchor="middle"
          fill="#f8fafc"
          fontSize="34"
          fontWeight="600"
          className="font-mono tabular-nums"
        >
          {clamped}
        </text>
        <text
          x={cx}
          y={cy + 2}
          textAnchor="middle"
          fill="#94a3b8"
          fontSize="11"
          className="font-mono"
        >
          RISK SCORE / 100
        </text>
      </svg>
      <p className={`text-xs font-mono uppercase tracking-wider mt-1 ${gradeTextColor}`}>
        {grade} Exposure
      </p>
    </div>
  );
}
