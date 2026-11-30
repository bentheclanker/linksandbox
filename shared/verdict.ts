import type { Finding, InternalVerdict, Severity, VerdictLevel } from "./types";

export const SEVERITY_SCORE: Record<Severity, number> = {
  malicious: 100,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

/** Same scoring as scanner.py, then mapped to the three UI labels. */
export function scoreFindings(findings: Finding[]): { score: number; verdict: InternalVerdict; level: VerdictLevel } {
  const sev = findings.map((f) => f.severity);
  const score = sev.reduce((s, x) => s + (SEVERITY_SCORE[x] ?? 0), 0);
  let verdict: InternalVerdict;
  if (sev.includes("malicious")) verdict = "MALICIOUS";
  else if (sev.includes("high") || score >= 5) verdict = "SUSPICIOUS";
  else if (score >= 2) verdict = "CAUTION";
  else verdict = "NO THREATS FOUND";
  return { score, verdict, level: toLevel(verdict) };
}

export function toLevel(verdict: InternalVerdict | string): VerdictLevel {
  if (verdict === "MALICIOUS" || verdict === "SUSPICIOUS") return "dangerous";
  if (verdict === "CAUTION") return "caution";
  return "safe";
}

export function levelLabel(level: VerdictLevel): string {
  if (level === "dangerous") return "Dangerous";
  if (level === "caution") return "Caution";
  return "Safe";
}
