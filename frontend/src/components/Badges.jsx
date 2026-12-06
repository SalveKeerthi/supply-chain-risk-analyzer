export const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"];

export const Severity = ({ level }) => <span className={`sev ${level.toLowerCase()}`}>{level}</span>;

export function SeverityBar({ counts }) {
  const parts = SEVERITIES.filter((s) => counts?.[s] > 0);
  if (!parts.length) return <span className="ok">✓ none</span>;
  return <span className="sevbar">{parts.map((s) => <span key={s} className={`sev ${s.toLowerCase()}`}>{counts[s]} {s[0]}</span>)}</span>;
}
