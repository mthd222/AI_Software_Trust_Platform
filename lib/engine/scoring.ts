import type { CategoryId, CategoryResult, Finding, RawFinding, Severity, Verdict } from "./types";

export const CATEGORY_META: Record<CategoryId, { label: string; weight: number }> = {
  secrets: { label: "Secrets", weight: 0.24 },
  ai_patterns: { label: "AI Code Patterns", weight: 0.22 },
  auth_api: { label: "Auth & API", weight: 0.2 },
  dependencies: { label: "Supply Chain", weight: 0.14 },
  config: { label: "Config & Docker", weight: 0.12 },
  prompt_security: { label: "Prompt Security", weight: 0.08 },
};

const SEVERITY_PENALTY: Record<Severity, number> = {
  critical: 45,
  high: 22,
  medium: 9,
  low: 3,
  info: 0,
};

/**
 * Category score: start at 100, subtract per-finding penalties with diminishing
 * returns (the 3rd critical doesn't tell you much more than the 1st two).
 */
function categoryScore(findings: Finding[]): number {
  const bySeverity = new Map<Severity, number>();
  for (const f of findings) bySeverity.set(f.severity, (bySeverity.get(f.severity) ?? 0) + 1);
  let penalty = 0;
  for (const [sev, count] of bySeverity) {
    const base = SEVERITY_PENALTY[sev];
    for (let i = 0; i < count; i++) penalty += base * Math.pow(0.6, i);
  }
  return Math.max(0, Math.round(100 - penalty));
}

export function score(rawFindings: RawFinding[]): {
  trustScore: number;
  verdict: Verdict;
  categories: CategoryResult[];
  findings: Finding[];
  severityCounts: Record<Severity, number>;
  fixMinutesToClear: number;
} {
  const order: Severity[] = ["critical", "high", "medium", "low", "info"];
  const findings: Finding[] = rawFindings
    .map((f, i) => ({ ...f, id: `F-${String(i + 1).padStart(3, "0")}` }))
    .sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity));

  const categories: CategoryResult[] = (Object.keys(CATEGORY_META) as CategoryId[]).map((id) => {
    const catFindings = findings.filter((f) => f.category === id);
    return {
      id,
      label: CATEGORY_META[id].label,
      weight: CATEGORY_META[id].weight,
      score: categoryScore(catFindings),
      findings: catFindings.length,
    };
  });

  let trustScore = Math.round(categories.reduce((acc, c) => acc + c.score * c.weight, 0));

  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 } as Record<Severity, number>;
  for (const f of findings) severityCounts[f.severity]++;

  // Hard caps: a single critical can't hide behind good averages.
  if (severityCounts.critical > 0) trustScore = Math.min(trustScore, 49);
  else if (severityCounts.high > 0) trustScore = Math.min(trustScore, 74);

  const verdict: Verdict = severityCounts.critical > 0 ? "no_go" : severityCounts.high > 0 ? "hold" : "cleared";

  const fixMinutesToClear = findings
    .filter((f) => f.severity === "critical" || f.severity === "high")
    .reduce((acc, f) => acc + f.fixMinutes, 0);

  return { trustScore, verdict, categories, findings, severityCounts, fixMinutesToClear };
}
