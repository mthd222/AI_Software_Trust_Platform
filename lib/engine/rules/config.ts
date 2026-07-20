import type { RawFinding, ScannedFile } from "../types";

/**
 * Docker, cloud and repository configuration review.
 */
export function scanConfig(files: ScannedFile[]): RawFinding[] {
  const findings: RawFinding[] = [];

  // --- Committed .env files (with real values, not templates) ---
  for (const f of files) {
    if (!/(^|\/)\.env(\.local|\.production|\.development)?$/.test(f.path)) continue;
    const valueLines = f.lines.filter((l) => /^[A-Z0-9_]+\s*=\s*.+/i.test(l) && !/^\s*#/.test(l));
    if (valueLines.length > 0) {
      findings.push({
        ruleId: "CFG-ENV-COMMITTED",
        category: "config",
        title: `Environment file ${f.path} is committed to the repository`,
        severity: "critical",
        explanation:
          ".env files hold live configuration — API keys, database passwords, signing secrets. Once committed they live in git history forever, even after deletion, and are exposed to anyone with repo access.",
        fix: "Add `.env*` to .gitignore, remove the file (`git rm --cached .env`), rotate every credential it contained, and keep a values-free `.env.example` as documentation.",
        fixMinutes: 30,
        file: f.path,
        line: 1,
        evidence: `${valueLines.length} configuration value(s) present`,
      });
    }
  }

  // --- .gitignore hygiene ---
  const gitignore = files.find((f) => /(^|\/)\.gitignore$/.test(f.path));
  const hasEnvFile = files.some((f) => /(^|\/)\.env/.test(f.path));
  if (!gitignore && files.length > 3) {
    findings.push({
      ruleId: "CFG-NO-GITIGNORE",
      category: "config",
      title: "No .gitignore file",
      severity: hasEnvFile ? "high" : "low",
      explanation:
        "Without a .gitignore it is easy to accidentally commit secrets, local databases, and build artifacts.",
      fix: "Add a .gitignore covering `.env*`, `node_modules/`, build output and local databases before the next commit.",
      fixMinutes: 5,
      file: ".gitignore",
      line: 1,
      evidence: "file absent",
    });
  } else if (gitignore && !/\.env/.test(gitignore.content)) {
    findings.push({
      ruleId: "CFG-GITIGNORE-NO-ENV",
      category: "config",
      title: ".gitignore does not exclude .env files",
      severity: "medium",
      explanation:
        "The .gitignore never mentions `.env`, so the next `git add .` will happily commit live secrets.",
      fix: "Append `.env*` (and `!.env.example`) to .gitignore.",
      fixMinutes: 2,
      file: gitignore.path,
      line: 1,
      evidence: "no .env pattern in .gitignore",
    });
  }

  // --- Dockerfile review ---
  for (const f of files) {
    if (!/(^|\/)Dockerfile[^/]*$/i.test(f.path)) continue;
    const lines = f.lines;

    if (!lines.some((l) => /^\s*USER\s+(?!root)\S+/i.test(l))) {
      findings.push({
        ruleId: "CFG-DOCKER-ROOT",
        category: "config",
        title: "Container runs as root",
        severity: "medium",
        explanation:
          "No USER instruction means the app runs as root inside the container. Any code-execution bug then hands the attacker root in the container — a much better starting point for escapes and lateral movement.",
        fix: "Create and switch to an unprivileged user: `RUN addgroup -S app && adduser -S app -G app` then `USER app` before CMD.",
        fixMinutes: 10,
        file: f.path,
        line: 1,
        evidence: "no USER instruction",
      });
    }

    lines.forEach((l, i) => {
      if (/^\s*(ENV|ARG)\s+[^\s=]*(SECRET|PASSWORD|TOKEN|API[_-]?KEY)[^\s=]*\s*[= ]\s*\S+/i.test(l) && !/=\s*$/.test(l)) {
        findings.push({
          ruleId: "CFG-DOCKER-SECRET-ENV",
          category: "config",
          title: "Secret baked into Docker image via ENV/ARG",
          severity: "high",
          explanation:
            "ENV/ARG values are stored in image layers and visible to anyone who can pull the image (`docker history`).",
          fix: "Pass secrets at runtime (`docker run -e`, compose `environment:`, or your platform's secret store) instead of baking them into the image.",
          fixMinutes: 15,
          file: f.path,
          line: i + 1,
          evidence: l.trim().slice(0, 120),
        });
      }
      if (/ADD\s+https?:\/\//i.test(l)) {
        findings.push({
          ruleId: "CFG-DOCKER-ADD-URL",
          category: "config",
          title: "Dockerfile downloads remote content with ADD",
          severity: "low",
          explanation: "Fetching remote files at build time without checksum verification is a supply-chain risk.",
          fix: "Use COPY for local files; if you must download, use curl with a pinned checksum verification step.",
          fixMinutes: 10,
          file: f.path,
          line: i + 1,
          evidence: l.trim().slice(0, 120),
        });
      }
      if (/^\s*FROM\s+\S+:latest\b/i.test(l)) {
        findings.push({
          ruleId: "CFG-DOCKER-LATEST",
          category: "config",
          title: "Base image pinned to :latest",
          severity: "low",
          explanation: "`:latest` makes builds non-reproducible — the base image can change under you at any time.",
          fix: "Pin a specific version tag (e.g. `node:22-alpine`) and update deliberately.",
          fixMinutes: 5,
          file: f.path,
          line: i + 1,
          evidence: l.trim().slice(0, 120),
        });
      }
    });
  }

  // --- docker-compose review ---
  for (const f of files) {
    if (!/(^|\/)(docker-)?compose[^/]*\.ya?ml$/i.test(f.path)) continue;
    f.lines.forEach((l, i) => {
      if (/privileged\s*:\s*true/i.test(l)) {
        findings.push({
          ruleId: "CFG-COMPOSE-PRIVILEGED",
          category: "config",
          title: "Compose service runs privileged",
          severity: "high",
          explanation: "privileged: true disables container isolation — a compromise of this service is a compromise of the host.",
          fix: "Remove `privileged: true`; grant only the specific capabilities the service needs via `cap_add`.",
          fixMinutes: 15,
          file: f.path,
          line: i + 1,
          evidence: l.trim().slice(0, 120),
        });
      }
      if (/\/var\/run\/docker\.sock/.test(l)) {
        findings.push({
          ruleId: "CFG-COMPOSE-DOCKERSOCK",
          category: "config",
          title: "Docker socket mounted into a container",
          severity: "high",
          explanation: "Mounting docker.sock gives the container full control of the Docker daemon — effectively root on the host.",
          fix: "Remove the mount, or use a proxy like tecnativa/docker-socket-proxy that exposes only the API calls you need.",
          fixMinutes: 20,
          file: f.path,
          line: i + 1,
          evidence: l.trim().slice(0, 120),
        });
      }
      const pw = l.match(/^(\s*-?\s*)([A-Z0-9_]*(PASSWORD|SECRET|KEY)[A-Z0-9_]*)\s*[:=]\s*(\S+)/i);
      if (pw && !/\$\{/.test(l) && !/(example|changeme|xxx)/i.test(l)) {
        findings.push({
          ruleId: "CFG-COMPOSE-PLAINTEXT-SECRET",
          category: "config",
          title: "Plaintext secret in compose file",
          severity: "medium",
          explanation: "Compose files are committed and shared; secrets in them spread with the repo.",
          fix: "Reference environment variables instead: `POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}` with the value supplied via a non-committed .env or your platform's secret store.",
          fixMinutes: 10,
          file: f.path,
          line: i + 1,
          evidence: `${pw[2]}=<redacted>`,
        });
      }
    });
  }

  // --- SQLite / local databases committed ---
  for (const f of files) {
    if (/\.(sqlite3?|db)$/.test(f.path)) {
      findings.push({
        ruleId: "CFG-DB-COMMITTED",
        category: "config",
        title: `Database file ${f.path} committed to the repository`,
        severity: "high",
        explanation: "A committed database can contain real user records, password hashes and tokens — all readable by anyone with the repo.",
        fix: "Remove it (`git rm --cached`), add the pattern to .gitignore, and audit what data it contained.",
        fixMinutes: 10,
        file: f.path,
        line: 1,
        evidence: "binary database file in repo",
      });
    }
  }

  return findings;
}
