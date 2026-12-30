/**
 * What a release gate needs from a scan, small enough to be read whole: the findings
 * that fail it, a count of the rest, and what was not covered.
 */
import { rank } from "../core/findings.ts";
import { isActive, type Decision, type Gate } from "../core/gate.ts";
import { groupDependencies } from "../core/group.ts";
import { SEVERITIES, type Finding, type ToolRun } from "../core/types.ts";

const bySeverity = (findings: Finding[]) => Object.fromEntries(SEVERITIES.map((s) => [s, findings.filter((f) => f.severity === s).length]));

export function toFailing(
  run: number, findings: Finding[], verdict: Pick<Gate, "open" | "failing">, decisions: Map<string, Decision>, tools: ToolRun[], uncovered: string[],
): string {
  const { open, failing } = verdict;
  const blocks = new Set(failing.map((f) => f.fingerprint));
  const counted = new Set(open.map((f) => f.fingerprint));
  const other = bySeverity(open.filter((f) => !blocks.has(f.fingerprint)));
  // Findings a person or a baseline let through are not the same as minor ones.
  const excused: Record<string, ReturnType<typeof bySeverity>> = {};
  const why = (f: Finding) => {
    const d = decisions.get(f.fingerprint);
    return isActive(d) ? d.kind : "baselined";
  };
  for (const kind of ["accepted", "false_positive", "baselined"]) {
    const list = findings.filter((f) => !counted.has(f.fingerprint) && why(f) === kind);
    if (list.length) excused[kind] = bySeverity(list);
  }
  const grouped = (f: Finding) => f.category === "dependency" && !!f.package;
  const code = failing
    .filter((f) => !grouped(f))
    .map((f) => ({ fingerprint: f.fingerprint, severity: f.severity, path: f.path, line: f.line, rule: f.ruleId, title: f.title.slice(0, 100), kev: f.kev || undefined, malicious: f.ruleId.startsWith("MAL-") || undefined }));
  // One row for each package: an upgrade is one job, however many advisories it clears.
  const packages = groupDependencies(failing).map((g) => {
    const all = failing.filter((f) => grouped(f) && f.path === g.path && f.package!.name === g.name && f.package!.version === g.version);
    return {
      severity: g.severity,
      package: `${g.name}@${g.version}`,
      path: g.path,
      fixed: g.fixed,
      // These stay after the upgrade to `fixed`.
      unfixed: all.filter((f) => !f.package!.fixed).length || undefined,
      kev: g.kev || undefined,
      malicious: all.some((f) => f.ruleId.startsWith("MAL-")) || undefined,
      advisories: all.map((f) => f.ruleId),
      fingerprints: all.map((f) => f.fingerprint),
    };
  });
  // Exploited and malicious first, then by severity, so a cut loses the least urgent.
  const urgent = (r: { kev?: boolean; malicious?: boolean }) => Number(!!(r.kev || r.malicious));
  const rows = [...code, ...packages].sort((a, b) => urgent(b) - urgent(a) || rank(a.severity) - rank(b.severity)).map((r) => JSON.stringify(r));
  const head = JSON.stringify({
    run, other, excused,
    tools: tools.map((t) => ({ tool: t.tool, status: t.status, detail: t.status === "ran" ? undefined : t.detail })),
    uncovered,
  });
  // The list comes last and one to a line: output cut short still shows the coverage.
  return `${head.slice(0, -1)},"failing":[${rows.map((r) => `\n${r}`).join(",")}]}`;
}
