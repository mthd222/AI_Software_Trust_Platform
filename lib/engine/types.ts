export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type CategoryId =
  | "secrets"
  | "ai_patterns"
  | "auth_api"
  | "prompt_security"
  | "dependencies"
  | "config";

export interface Finding {
  id: string;
  category: CategoryId;
  ruleId: string;
  title: string;
  severity: Severity;
  /** Plain-English explanation of why this matters for deployment. */
  explanation: string;
  /** Concrete, copy-pasteable guidance on how to fix it. */
  fix: string;
  /** Estimated minutes to fix. */
  fixMinutes: number;
  file: string;
  line: number;
  /** Redacted evidence — never contains a full secret value. */
  evidence: string;
}

export interface CategoryResult {
  id: CategoryId;
  label: string;
  /** 0-100, higher is safer. */
  score: number;
  findings: number;
  weight: number;
}

export type Verdict = "cleared" | "hold" | "no_go";

export interface ScanStats {
  files: number;
  linesScanned: number;
  skipped: number;
  durationMs: number;
}

export interface ScanResult {
  id: string;
  target: string;
  targetType: "github" | "local" | "sample";
  createdAt: string;
  trustScore: number;
  verdict: Verdict;
  /** Total estimated time to clear all critical/high findings, in minutes. */
  fixMinutesToClear: number;
  categories: CategoryResult[];
  findings: Finding[];
  stats: ScanStats;
  severityCounts: Record<Severity, number>;
}

export interface ScannedFile {
  /** Path relative to the scanned root, forward slashes. */
  path: string;
  content: string;
  lines: string[];
}

export interface RawFinding {
  ruleId: string;
  category: CategoryId;
  title: string;
  severity: Severity;
  explanation: string;
  fix: string;
  fixMinutes: number;
  file: string;
  line: number;
  evidence: string;
}

export type Scanner = (files: ScannedFile[]) => RawFinding[] | Promise<RawFinding[]>;
