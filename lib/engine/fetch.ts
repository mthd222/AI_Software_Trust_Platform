import { createHash, randomUUID } from "node:crypto";
import { mkdtemp, readdir, readFile, rm, stat } from "node:fs/promises";
import { createWriteStream } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { pipeline } from "node:stream/promises";
import { Readable } from "node:stream";
import * as tar from "tar";
import type { ScannedFile } from "./types";

/** Hard resource limits — protect the scanner host from hostile repos. */
const MAX_TARBALL_BYTES = 80 * 1024 * 1024; // 80 MB download cap
const MAX_FILE_BYTES = 512 * 1024; // per-file read cap
const MAX_FILES = 4000;
const MAX_TOTAL_BYTES = 120 * 1024 * 1024;

export function parseGithubUrl(url: string): { owner: string; repo: string } | null {
  const rx = /^https:\/\/github\.com\/([A-Za-z0-9](?:[A-Za-z0-9-]{0,38})?)\/([A-Za-z0-9._-]{1,100})(?:\.git)?\/?$/;
  const m = url.trim().match(rx);
  if (!m) return null;
  const repo = m[2].replace(/\.git$/, "");
  if (repo === "." || repo === "..") return null;
  return { owner: m[1], repo };
}

const SKIP_DIRS = new Set([
  "node_modules", ".git", ".next", "dist", "build", "out", "vendor", "__pycache__",
  ".venv", "venv", "coverage", ".turbo", ".cache", "target",
]);

const BINARY_EXT =
  /\.(png|jpe?g|gif|webp|ico|svg|woff2?|ttf|otf|eot|mp[34]|webm|zip|gz|tgz|jar|exe|dll|so|dylib|pdf|bin|wasm|class|pyc)$/i;

/** Extensions/names worth reading. Everything else is counted but not parsed. */
function isTextCandidate(p: string): boolean {
  if (BINARY_EXT.test(p)) return false;
  const base = path.basename(p);
  if (/^(Dockerfile|Procfile|Makefile|\.env.*|\.gitignore|\.dockerignore)/.test(base)) return true;
  return /\.(js|jsx|ts|tsx|mjs|cjs|py|rb|php|go|java|rs|c|cpp|h|cs|json|ya?ml|toml|ini|cfg|conf|env|sh|ps1|sql|md|txt|html|css|tf|hcl)$/i.test(
    p
  );
}

/** Note binary DB files so the config scanner can flag them without reading them. */
function isFlaggableBinary(p: string): boolean {
  return /\.(sqlite3?|db)$/i.test(p);
}

export interface CollectResult {
  files: ScannedFile[];
  totalFiles: number;
  skipped: number;
}

/** Recursively collect scannable files under root with strict limits. */
export async function collectFiles(root: string): Promise<CollectResult> {
  const files: ScannedFile[] = [];
  let totalFiles = 0;
  let skipped = 0;
  let totalBytes = 0;
  const rootResolved = path.resolve(root);

  async function walk(dir: string): Promise<void> {
    if (totalFiles > MAX_FILES) return;
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (totalFiles > MAX_FILES) return;
      const full = path.join(dir, e.name);
      // never follow symlinks — prevents reading outside the extraction root
      if (e.isSymbolicLink()) {
        skipped++;
        continue;
      }
      if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name) || e.name.startsWith(".git")) continue;
        await walk(full);
        continue;
      }
      if (!e.isFile()) continue;
      totalFiles++;
      const rel = path.relative(rootResolved, full).split(path.sep).join("/");
      if (isFlaggableBinary(rel)) {
        files.push({ path: rel, content: "", lines: [] });
        continue;
      }
      if (!isTextCandidate(rel)) {
        skipped++;
        continue;
      }
      try {
        const s = await stat(full);
        if (s.size > MAX_FILE_BYTES || totalBytes + s.size > MAX_TOTAL_BYTES) {
          skipped++;
          continue;
        }
        totalBytes += s.size;
        const content = await readFile(full, "utf8");
        files.push({ path: rel, content, lines: content.split("\n") });
      } catch {
        skipped++;
      }
    }
  }

  await walk(rootResolved);
  return { files, totalFiles, skipped };
}

/**
 * Download a public GitHub repo tarball into a temp dir and extract it with
 * size caps and path-traversal protection (tar's default strict mode).
 * Returns the extraction root; caller must cleanup().
 */
export async function fetchGithubRepo(owner: string, repo: string): Promise<{ root: string; cleanup: () => Promise<void> }> {
  const work = await mkdtemp(path.join(tmpdir(), "preflight-"));
  const cleanup = async () => {
    await rm(work, { recursive: true, force: true }).catch(() => {});
  };

  try {
    const url = `https://codeload.github.com/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/tar.gz/HEAD`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 60_000);
    let res: Response;
    try {
      res = await fetch(url, { signal: controller.signal, redirect: "error" });
    } finally {
      clearTimeout(timer);
    }
    if (res.status === 404) throw new Error("Repository not found. Only public GitHub repositories can be scanned.");
    if (!res.ok || !res.body) throw new Error(`GitHub returned ${res.status} while downloading the repository.`);

    const declared = Number(res.headers.get("content-length") ?? 0);
    if (declared > MAX_TARBALL_BYTES) throw new Error("Repository is too large to scan (over 80 MB compressed).");

    // Stream to disk with a running size cap (content-length may be absent).
    const tarPath = path.join(work, "repo.tar.gz");
    let received = 0;
    const reader = Readable.fromWeb(res.body as import("node:stream/web").ReadableStream);
    const capped = new Readable({
      read() {},
    });
    reader.on("data", (chunk: Buffer) => {
      received += chunk.length;
      if (received > MAX_TARBALL_BYTES) {
        reader.destroy();
        capped.destroy(new Error("Repository is too large to scan (over 80 MB compressed)."));
        return;
      }
      capped.push(chunk);
    });
    reader.on("end", () => capped.push(null));
    reader.on("error", (err) => capped.destroy(err));
    await pipeline(capped, createWriteStream(tarPath));

    const extractRoot = path.join(work, "src");
    await tar.x({ file: tarPath, cwd: work, strip: 0 });
    // codeload tarballs contain a single top dir like repo-HEAD; find it.
    const entries = await readdir(work, { withFileTypes: true });
    const topDir = entries.find((e) => e.isDirectory() && e.name !== "src");
    if (!topDir) throw new Error("Could not extract the repository archive.");
    return { root: path.join(work, topDir.name), cleanup };
  } catch (err) {
    await cleanup();
    throw err;
  }
}

export function scanId(): string {
  return createHash("sha1").update(randomUUID()).digest("hex").slice(0, 12);
}
