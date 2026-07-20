import path from "node:path";
import { collectFiles, fetchGithubRepo, parseGithubUrl, scanId } from "./fetch";
import { scanAiPatterns } from "./rules/aipatterns";
import { scanAuthApi } from "./rules/authapi";
import { scanConfig } from "./rules/config";
import { scanDependencies } from "./rules/deps";
import { scanPromptSecurity } from "./rules/promptsec";
import { scanSecrets } from "./rules/secrets";
import { score } from "./scoring";
import type { RawFinding, ScanResult, ScannedFile } from "./types";

async function runScanners(files: ScannedFile[]): Promise<RawFinding[]> {
  const [secrets, ai, auth, prompt, config, deps] = await Promise.all([
    scanSecrets(files),
    scanAiPatterns(files),
    scanAuthApi(files),
    scanPromptSecurity(files),
    scanConfig(files),
    scanDependencies(files),
  ]);
  return [...secrets, ...ai, ...auth, ...prompt, ...config, ...deps];
}

async function buildResult(
  target: string,
  targetType: ScanResult["targetType"],
  root: string,
  started: number
): Promise<ScanResult> {
  const { files, totalFiles, skipped } = await collectFiles(root);
  if (files.length === 0) {
    throw new Error("No scannable source files were found in this repository.");
  }
  const raw = await runScanners(files);
  const scored = score(raw);
  const linesScanned = files.reduce((acc, f) => acc + f.lines.length, 0);
  return {
    id: scanId(),
    target,
    targetType,
    createdAt: new Date().toISOString(),
    ...scored,
    stats: {
      files: totalFiles,
      linesScanned,
      skipped,
      durationMs: Date.now() - started,
    },
  };
}

export async function scanGithub(url: string): Promise<ScanResult> {
  const parsed = parseGithubUrl(url);
  if (!parsed) throw new Error("That doesn't look like a public GitHub repository URL (expected https://github.com/owner/repo).");
  const started = Date.now();
  const { root, cleanup } = await fetchGithubRepo(parsed.owner, parsed.repo);
  try {
    return await buildResult(`github.com/${parsed.owner}/${parsed.repo}`, "github", root, started);
  } finally {
    await cleanup();
  }
}

/** Scan the bundled intentionally-vulnerable sample app (demo mode). */
export async function scanSample(): Promise<ScanResult> {
  const started = Date.now();
  const root = path.join(process.cwd(), "samples", "vulnerable-demo");
  const result = await buildResult("samples/vulnerable-demo (built-in demo)", "sample", root, started);
  return result;
}
