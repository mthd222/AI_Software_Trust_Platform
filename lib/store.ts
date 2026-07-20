import { mkdir, readFile, readdir, writeFile, unlink } from "node:fs/promises";
import path from "node:path";
import type { ScanResult } from "./engine/types";

/**
 * Simple JSON-on-disk persistence. One file per scan under DATA_DIR/scans.
 * Suitable for the single-node MVP; swap for Postgres when multi-node.
 */
const DATA_DIR = process.env.DATA_DIR
  ? path.resolve(process.env.DATA_DIR)
  : path.join(process.cwd(), "data");
const SCANS_DIR = path.join(DATA_DIR, "scans");
const ID_RX = /^[a-f0-9]{12}$/;

async function ensureDir(): Promise<void> {
  await mkdir(SCANS_DIR, { recursive: true });
}

export async function saveScan(result: ScanResult): Promise<void> {
  await ensureDir();
  if (!ID_RX.test(result.id)) throw new Error("invalid scan id");
  await writeFile(path.join(SCANS_DIR, `${result.id}.json`), JSON.stringify(result), "utf8");
}

export async function getScan(id: string): Promise<ScanResult | null> {
  if (!ID_RX.test(id)) return null; // blocks path traversal via id
  try {
    const raw = await readFile(path.join(SCANS_DIR, `${id}.json`), "utf8");
    return JSON.parse(raw) as ScanResult;
  } catch {
    return null;
  }
}

export interface ScanSummary {
  id: string;
  target: string;
  targetType: ScanResult["targetType"];
  createdAt: string;
  trustScore: number;
  verdict: ScanResult["verdict"];
  findings: number;
  critical: number;
  high: number;
}

export async function listScans(): Promise<ScanSummary[]> {
  await ensureDir();
  let names: string[];
  try {
    names = await readdir(SCANS_DIR);
  } catch {
    return [];
  }
  const summaries: ScanSummary[] = [];
  for (const name of names) {
    if (!name.endsWith(".json")) continue;
    const scan = await getScan(name.replace(/\.json$/, ""));
    if (!scan) continue;
    summaries.push({
      id: scan.id,
      target: scan.target,
      targetType: scan.targetType,
      createdAt: scan.createdAt,
      trustScore: scan.trustScore,
      verdict: scan.verdict,
      findings: scan.findings.length,
      critical: scan.severityCounts.critical,
      high: scan.severityCounts.high,
    });
  }
  summaries.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  return summaries;
}

export async function deleteScan(id: string): Promise<boolean> {
  if (!ID_RX.test(id)) return false;
  try {
    await unlink(path.join(SCANS_DIR, `${id}.json`));
    return true;
  } catch {
    return false;
  }
}
