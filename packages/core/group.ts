import { rank } from "./findings.ts";
import type { Finding, Severity } from "./types.ts";

export interface PackageGroup {
  name: string;
  version: string;
  ecosystem: string;
  path: string;
  severity: Severity;
  count: number;
  example: string;
  /** Lowest version that clears every advisory with a known fix. */
  fixed?: string;
  context?: string;
  /** Any advisory in the group is on the known-exploited list. */
  kev?: boolean;
  epss?: number;
}

export function compareVersions(a: string, b: string): number {
  return a.localeCompare(b, "en", { numeric: true });
}

/** One upgrade usually clears many advisories, so that is the unit of work. */
export function groupDependencies(findings: Finding[]): PackageGroup[] {
  const groups = new Map<string, PackageGroup>();
  for (const f of findings) {
    if (f.category !== "dependency" || !f.package) continue;
    const { name, version, ecosystem, fixed } = f.package;
    const key = `${f.path}|${name}|${version}`;
    const g = groups.get(key);
    if (!g) groups.set(key, { name, version, ecosystem, path: f.path, severity: f.severity, count: 1, example: f.ruleId, fixed, context: f.context, kev: f.kev, epss: f.epss });
    else {
      g.count++;
      if (f.kev && !g.kev) [g.kev, g.example] = [true, f.ruleId];
      if (f.epss !== undefined) g.epss = Math.max(g.epss ?? 0, f.epss);
      if (rank(f.severity) < rank(g.severity)) [g.severity, g.example] = [f.severity, g.kev ? g.example : f.ruleId];
      if (fixed && (!g.fixed || compareVersions(fixed, g.fixed) > 0)) g.fixed = fixed;
    }
  }
  return [...groups.values()].sort((a, b) => Number(!!b.kev) - Number(!!a.kev) || rank(a.severity) - rank(b.severity) || a.name.localeCompare(b.name));
}
