/**
 * Public exploit data: CISA's Known Exploited Vulnerabilities list and FIRST's EPSS scores.
 * Both are whole-list downloads, so nothing about the target is sent.
 */
import { mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { gunzipSync } from "node:zlib";
import { home } from "./lock.ts";
import type { Finding } from "./types.ts";

export const SOURCES = {
  kev: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
  epss: "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
};
const MAX_AGE_MS = 24 * 3600_000;
const MAX_BYTES = 200 * 1024 * 1024;
/** The real lists only grow. Far fewer entries means a truncated or substituted file. */
const MIN_KEV = 1000;
const MIN_EPSS = 100_000;
const MAX_STALE_DAYS = 7;

export interface Intel {
  kev: Set<string>;
  epss: Map<string, number>;
  /** Which data was used, kept with the run so a ranking can be explained later. */
  info: { kevVersion: string; epssModel: string; epssDate: string };
}

export function parseIntel(kevJson: string, epssCsv: string): Intel {
  const doc = JSON.parse(kevJson);
  const kev = new Set<string>(doc.vulnerabilities.map((v: { cveID: string }) => v.cveID));
  const lines = epssCsv.split("\n");
  const [, epssModel, epssDate] = /model_version:([^,]+),score_date:(\S+)/.exec(lines[0]) ?? [];
  const epss = new Map<string, number>();
  for (const line of lines) {
    const [cve, score] = line.split(",");
    if (cve.startsWith("CVE-")) epss.set(cve, Number(score));
  }
  // An error page or a truncated file must not read as "nothing is exploited".
  if (!kev.size || !epss.size || !epssModel) throw new Error("exploit data is empty or not in the expected format");
  return { kev, epss, info: { kevVersion: String(doc.catalogVersion), epssModel, epssDate } };
}

/** A download replaces the cached copy only once it has been checked. */
async function refresh(url: string, path: string, check: (body: Buffer) => void): Promise<void> {
  const res = await fetch(url, { signal: AbortSignal.timeout(60_000) });
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  const body = Buffer.from(await res.arrayBuffer());
  if (body.length > MAX_BYTES) throw new Error(`${url}: response too large`);
  check(body);
  writeFileSync(`${path}.part`, body);
  renameSync(`${path}.part`, path);
}

const age = (path: string) => {
  try {
    return Date.now() - statSync(path).mtimeMs;
  } catch {
    return Infinity;
  }
};

const unzip = (b: Buffer) => gunzipSync(b, { maxOutputLength: MAX_BYTES }).toString();

const CHECKS = {
  kev(body: Buffer) {
    if (!(JSON.parse(body.toString()).vulnerabilities?.length >= MIN_KEV)) throw new Error("the known-exploited list is truncated");
  },
  epss(body: Buffer) {
    if (unzip(body).split("\n").length < MIN_EPSS) throw new Error("the EPSS file is truncated");
  },
};

/**
 * `usable` is false when the data cannot be relied on to say what is exploited.
 * `problem` is set whenever the ranking may be missing
 * something, and belongs in the coverage report.
 */
export async function loadIntel(offline: boolean): Promise<{ intel?: Intel; problem?: string; usable: boolean }> {
  const dir = join(home(), "intel");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const paths = { kev: join(dir, "kev.json"), epss: join(dir, "epss.csv.gz") };
  let failed = "";
  if (!offline)
    for (const key of ["kev", "epss"] as const)
      if (age(paths[key]) > MAX_AGE_MS) await refresh(SOURCES[key], paths[key], CHECKS[key]).catch((e: Error) => (failed = e.message));
  try {
    const kev = readFileSync(paths.kev);
    const epss = readFileSync(paths.epss);
    CHECKS.kev(kev);
    CHECKS.epss(epss);
    const intel = parseIntel(kev.toString(), unzip(epss));
    const days = Math.floor(Math.max(age(paths.kev), age(paths.epss)) / (24 * 3600_000));
    return { intel, usable: days < MAX_STALE_DAYS, problem: days >= 2 || failed ? `known-exploited and EPSS data is ${days} day(s) old${failed ? ` (update failed: ${failed})` : ""}` : undefined };
  } catch {
    return { usable: false, problem: `no known-exploited or EPSS data${offline ? " (--offline, none cached)" : failed ? ` (${failed})` : ""}: findings are not ranked by exploitation` };
  }
}

export function enrich(f: Finding, intel: Intel): Finding {
  const cves = [f.ruleId, ...(f.aliases ?? [])].filter((i) => i.startsWith("CVE-"));
  if (!cves.length) return f;
  const scores = cves.map((c) => intel.epss.get(c)).filter((s): s is number => s !== undefined);
  return { ...f, kev: cves.some((c) => intel.kev.has(c)) || undefined, epss: scores.length ? Math.max(...scores) : undefined };
}
