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

/** Where a pre-release suffix starts. A lone `a`, `b`, `c` or `m` needs a number: OpenSSL's `1.1.1a` is a later release. */
const PRE_RELEASE = /~|(?<=\d)[-._]?(?:(?:alpha|beta|preview|pre|rc|dev|snapshot|canary|next|nightly|experimental|milestone)(?![a-z])|[abcm](?=\d))|-(?:0\.)?\d{14}-[0-9a-f]{12}/i;

function parts(version: string): [epoch: number, release: string, pre: string] {
  const [, epoch = "0", rest] = /^(?:(\d+):)?v?(.*)$/s.exec(version)!;
  const at = rest.search(PRE_RELEASE);
  // 2.0 and 2.0.0 are one release, so a pre-release of either sorts before both.
  const release = (at < 0 ? rest : rest.slice(0, at)).replace(/^(\d+(?:\.\d+)*?)(?:\.0)+$/, "$1");
  // `dev` comes before alpha.
  return [Number(epoch), release, at < 0 ? "" : rest.slice(at).replace(/^[-._]?(?=dev)/i, "0")];
}

export function compareVersions(a: string, b: string): number {
  const [x, y] = [parts(a), parts(b)];
  const order = (p: string, q: string) => p.localeCompare(q, "en", { numeric: true });
  return x[0] - y[0] || order(x[1], y[1]) || Number(!x[2]) - Number(!y[2]) || order(x[2], y[2]);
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
