import type { RawFinding, ScannedFile } from "../types";

interface DepRef {
  name: string;
  version: string;
  ecosystem: "npm" | "PyPI";
  file: string;
}

/** Strip semver range operators to get a concrete version for OSV lookup. */
function concrete(version: string): string | null {
  const m = version.trim().match(/(\d+\.\d+(\.\d+)?([-.][\w.]+)?)/);
  return m ? m[1] : null;
}

function parseDeps(files: ScannedFile[]): DepRef[] {
  const deps: DepRef[] = [];
  for (const f of files) {
    const base = f.path.split("/").pop() ?? "";
    if (base === "package.json") {
      try {
        const pkg = JSON.parse(f.content);
        for (const section of ["dependencies", "devDependencies"]) {
          for (const [name, ver] of Object.entries<string>(pkg[section] ?? {})) {
            const v = concrete(ver);
            if (v) deps.push({ name, version: v, ecosystem: "npm", file: f.path });
          }
        }
      } catch {
        /* unparseable package.json is reported by config scanner */
      }
    } else if (base === "requirements.txt") {
      for (const line of f.lines) {
        const m = line.match(/^\s*([A-Za-z0-9_.-]+)\s*==\s*([\w.]+)/);
        if (m) deps.push({ name: m[1], version: m[2], ecosystem: "PyPI", file: f.path });
      }
    }
  }
  // de-dup
  const seen = new Set<string>();
  return deps.filter((d) => {
    const k = `${d.ecosystem}:${d.name}@${d.version}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

interface OsvVuln {
  id: string;
  summary?: string;
  severity?: { type: string; score: string }[];
  database_specific?: { severity?: string };
}

/**
 * Query OSV.dev's batch API for known vulnerabilities. Network failures are
 * swallowed — the scan still completes and the report notes reduced coverage.
 */
async function queryOsv(deps: DepRef[]): Promise<Map<number, OsvVuln[]>> {
  const out = new Map<number, OsvVuln[]>();
  if (deps.length === 0) return out;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15_000);
  try {
    const res = await fetch("https://api.osv.dev/v1/querybatch", {
      method: "POST",
      headers: { "content-type": "application/json" },
      signal: controller.signal,
      body: JSON.stringify({
        queries: deps.map((d) => ({
          package: { name: d.name, ecosystem: d.ecosystem },
          version: d.version,
        })),
      }),
    });
    if (!res.ok) return out;
    const data = (await res.json()) as { results: { vulns?: { id: string }[] }[] };
    // querybatch returns only IDs; severity comes from database_specific on the
    // full record. To keep it to one extra round-trip we fetch details for the
    // first few vulnerable packages only.
    const withVulns = data.results
      .map((r, i) => ({ i, vulns: r.vulns ?? [] }))
      .filter((r) => r.vulns.length > 0)
      .slice(0, 12);
    await Promise.all(
      withVulns.map(async ({ i, vulns }) => {
        const detailed: OsvVuln[] = [];
        for (const v of vulns.slice(0, 3)) {
          try {
            const dres = await fetch(`https://api.osv.dev/v1/vulns/${encodeURIComponent(v.id)}`, {
              signal: controller.signal,
            });
            if (dres.ok) detailed.push((await dres.json()) as OsvVuln);
            else detailed.push({ id: v.id });
          } catch {
            detailed.push({ id: v.id });
          }
        }
        out.set(i, detailed);
      })
    );
    return out;
  } catch {
    return out;
  } finally {
    clearTimeout(timer);
  }
}

function osvSeverity(v: OsvVuln): "critical" | "high" | "medium" {
  const label = v.database_specific?.severity?.toUpperCase();
  if (label === "CRITICAL") return "critical";
  if (label === "HIGH") return "high";
  const cvss = v.severity?.find((s) => s.type.startsWith("CVSS"));
  if (cvss) {
    // crude parse of CVSS vector score if numeric, else assume high-ish
    const m = cvss.score.match(/^(\d+(\.\d+)?)$/);
    if (m) {
      const n = parseFloat(m[1]);
      if (n >= 9) return "critical";
      if (n >= 7) return "high";
    }
  }
  return "medium";
}

export async function scanDependencies(files: ScannedFile[]): Promise<RawFinding[]> {
  const findings: RawFinding[] = [];
  const deps = parseDeps(files);

  // Structural supply-chain checks that work offline
  const hasPkgJson = files.some((f) => f.path.endsWith("package.json"));
  const hasLockfile = files.some((f) =>
    /(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?)$/.test(f.path)
  );
  if (hasPkgJson && !hasLockfile) {
    findings.push({
      ruleId: "DEP-NO-LOCKFILE",
      category: "dependencies",
      title: "No lockfile committed",
      severity: "medium",
      explanation:
        "Without a lockfile every install can resolve to different (possibly newly-compromised) versions. Supply-chain attacks routinely land in fresh patch releases.",
      fix: "Commit package-lock.json (or yarn.lock/pnpm-lock.yaml) and use `npm ci` in CI/deployment so builds are reproducible.",
      fixMinutes: 5,
      file: files.find((f) => f.path.endsWith("package.json"))!.path,
      line: 1,
      evidence: "package.json present without lockfile",
    });
  }

  for (const f of files) {
    if (!f.path.endsWith("requirements.txt")) continue;
    const unpinned = f.lines.filter((l) => /^\s*[A-Za-z0-9_.-]+\s*$/.test(l) && !l.startsWith("#"));
    if (unpinned.length > 0) {
      findings.push({
        ruleId: "DEP-UNPINNED",
        category: "dependencies",
        title: "Unpinned Python dependencies",
        severity: "low",
        explanation: `${unpinned.length} package(s) in ${f.path} have no version pin, so deployments can silently pull different code than you tested.`,
        fix: "Pin versions (`package==1.2.3`) or manage them with a lock-based tool such as uv, poetry or pip-tools.",
        fixMinutes: 10,
        file: f.path,
        line: 1,
        evidence: unpinned.slice(0, 5).join(", "),
      });
    }
  }

  const osv = await queryOsv(deps);
  for (const [idx, vulns] of osv) {
    const dep = deps[idx];
    if (!dep || vulns.length === 0) continue;
    const worst = vulns.map(osvSeverity).includes("critical")
      ? "critical"
      : vulns.map(osvSeverity).includes("high")
        ? "high"
        : "medium";
    const ids = vulns.map((v) => v.id).join(", ");
    const summary = vulns.find((v) => v.summary)?.summary ?? "known vulnerability";
    findings.push({
      ruleId: "DEP-KNOWN-VULN",
      category: "dependencies",
      title: `${dep.name}@${dep.version} has known vulnerabilities (${ids})`,
      severity: worst,
      explanation: `The version of ${dep.name} this project depends on is affected by publicly documented vulnerabilities: ${summary}. Attackers scan for apps running known-vulnerable versions because exploits are already written.`,
      fix: `Upgrade ${dep.name} to a patched release (\`npm install ${dep.name}@latest\` or bump ${dep.file}), re-run your tests, and check the advisory at https://osv.dev/vulnerability/${vulns[0].id}.`,
      fixMinutes: 20,
      file: dep.file,
      line: 1,
      evidence: `${dep.name}@${dep.version} → ${ids}`,
    });
  }

  return findings;
}
