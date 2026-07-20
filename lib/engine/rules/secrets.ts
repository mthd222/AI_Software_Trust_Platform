import type { RawFinding, ScannedFile } from "../types";

interface SecretRule {
  id: string;
  title: string;
  pattern: RegExp;
  severity: "critical" | "high";
  entropyCheck?: boolean;
  fix: string;
  fixMinutes: number;
}

// Patterns modelled on gitleaks/trufflehog rule sets, tuned for the secrets
// AI assistants most often hardcode into generated apps.
const RULES: SecretRule[] = [
  {
    id: "SECRET-AWS-KEY",
    title: "AWS access key ID",
    pattern: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g,
    severity: "critical",
    fix: "Rotate this key in the AWS IAM console immediately, then load credentials from environment variables or an AWS credentials provider instead of source code.",
    fixMinutes: 20,
  },
  {
    id: "SECRET-ANTHROPIC",
    title: "Anthropic API key",
    pattern: /\bsk-ant-[a-zA-Z0-9_-]{20,}\b/g,
    severity: "critical",
    fix: "Revoke the key in the Anthropic Console, create a new one, and read it from process.env / os.environ at runtime. Never commit it.",
    fixMinutes: 10,
  },
  {
    id: "SECRET-OPENAI",
    title: "OpenAI API key",
    pattern: /\bsk-(proj-)?[a-zA-Z0-9_-]{32,}\b/g,
    severity: "critical",
    fix: "Revoke the key in the OpenAI dashboard, create a new one, and load it from an environment variable.",
    fixMinutes: 10,
  },
  {
    id: "SECRET-GITHUB-TOKEN",
    title: "GitHub token",
    pattern: /\b(ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{36,}\b/g,
    severity: "critical",
    fix: "Revoke the token at github.com/settings/tokens and switch to environment variables or a GitHub App installation token.",
    fixMinutes: 10,
  },
  {
    id: "SECRET-STRIPE",
    title: "Stripe secret key",
    pattern: /\b(sk|rk)_(live|test)_[A-Za-z0-9]{20,}\b/g,
    severity: "critical",
    fix: "Roll the key in the Stripe dashboard. Live-mode keys in source code allow anyone with repo access to move real money.",
    fixMinutes: 15,
  },
  {
    id: "SECRET-GOOGLE-API",
    title: "Google API key",
    pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    severity: "high",
    fix: "Regenerate the key in Google Cloud Console and add HTTP-referrer or IP restrictions. Load it from environment configuration.",
    fixMinutes: 15,
  },
  {
    id: "SECRET-SLACK",
    title: "Slack token",
    pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
    severity: "critical",
    fix: "Revoke the token in your Slack app settings and reissue. Slack tokens grant read/write access to workspace messages.",
    fixMinutes: 10,
  },
  {
    id: "SECRET-PRIVATE-KEY",
    title: "Private key material",
    pattern: /-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY( BLOCK)?-----/g,
    severity: "critical",
    fix: "Remove the key from the repository, rotate it wherever it is used (SSH, TLS, signing), and store keys in a secrets manager or deployment secret store.",
    fixMinutes: 30,
  },
  {
    id: "SECRET-JWT-HARDCODED",
    title: "Hardcoded JWT",
    pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    severity: "high",
    fix: "Remove the token. If it was a real session or service token, invalidate it server-side. Tokens belong in runtime configuration, not source.",
    fixMinutes: 10,
  },
  {
    id: "SECRET-DB-URL",
    title: "Database connection string with password",
    pattern: /\b(postgres(ql)?|mysql|mongodb(\+srv)?|redis):\/\/[^\s:@"']+:[^\s@"']+@[^\s"']+/g,
    severity: "critical",
    fix: "Change the database password now, then move the connection string into an environment variable (e.g. DATABASE_URL) supplied at deploy time.",
    fixMinutes: 20,
  },
  {
    id: "SECRET-GENERIC-ASSIGN",
    title: "Hardcoded credential assignment",
    pattern:
      /\b(api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|auth[_-]?token|access[_-]?token|password|passwd)\b\s*[:=]\s*["'][A-Za-z0-9+/_=\-.]{16,}["']/gi,
    severity: "high",
    entropyCheck: true,
    fix: "Replace the literal value with a reference to an environment variable and rotate the credential if it was ever pushed to a remote.",
    fixMinutes: 15,
  },
];

/** Shannon entropy — used to skip obvious placeholders like "your-api-key-here". */
function entropy(s: string): number {
  const freq = new Map<string, number>();
  for (const ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of freq.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

const PLACEHOLDER = /\b(your|example|sample|placeholder|changeme|change-me|xxx+|dummy|test-?key|<[^>]*>|\$\{)/i;

/** Mask everything but a short prefix/suffix so reports never leak the secret. */
export function redact(value: string): string {
  if (value.length <= 8) return "****";
  return `${value.slice(0, 4)}${"*".repeat(Math.min(12, value.length - 8))}${value.slice(-4)}`;
}

const SKIP_FILES = /(\.lock|-lock\.(json|yaml)|\.min\.(js|css)|\.map)$/;

export function scanSecrets(files: ScannedFile[]): RawFinding[] {
  const findings: RawFinding[] = [];
  for (const file of files) {
    if (SKIP_FILES.test(file.path)) continue;
    const isEnvExample = /\.env\.(example|sample|template)$/i.test(file.path);
    if (isEnvExample) continue;

    for (const rule of RULES) {
      rule.pattern.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = rule.pattern.exec(file.content)) !== null) {
        const value = m[0];
        if (PLACEHOLDER.test(value)) continue;
        if (rule.entropyCheck) {
          const quoted = value.match(/["']([^"']+)["']/)?.[1] ?? value;
          if (PLACEHOLDER.test(quoted) || entropy(quoted) < 3.2) continue;
        }
        const line = file.content.slice(0, m.index).split("\n").length;
        const isTrackedEnv = /(^|\/)\.env(\..+)?$/i.test(file.path);
        findings.push({
          ruleId: rule.id,
          category: "secrets",
          title: isTrackedEnv ? `${rule.title} in committed .env file` : rule.title,
          severity: rule.severity,
          explanation: `A ${rule.title.toLowerCase()} appears in ${file.path}. Anyone who can read this repository — including bots that continuously scrape public GitHub — can use this credential. AI coding assistants frequently paste working keys directly into code during development, and they are almost never rotated afterwards.`,
          fix: rule.fix,
          fixMinutes: rule.fixMinutes,
          file: file.path,
          line,
          evidence: redact(value),
        });
      }
    }
  }
  return findings;
}
