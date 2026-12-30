/**
 * What a release gate needs from a scan, small enough to be read whole: the findings
 * that fail it, a count of the rest, and what was not covered.
 */
import { groupDependencies } from "../core/group.ts";
import { SEVERITIES, type Finding, type ToolRun } from "../core/types.ts";

export function toFailing(run: number, findings: Finding[], failing: Finding[], tools: ToolRun[], uncovered: string[]): string {
  const blocks = new Set(failing.map((f) => f.fingerprint));
  const other = Object.fromEntries(SEVERITIES.map((s) => [s, findings.filter((f) => f.severity === s && !blocks.has(f.fingerprint)).length]));
  const grouped = (f: Finding) => f.category === "dependency" && !!f.package;
  const code = failing
    .filter((f) => !grouped(f))
    .map((f) => ({ fingerprint: f.fingerprint, severity: f.severity, path: f.path, line: f.line, rule: f.ruleId, title: f.title.slice(0, 100), kev: f.kev || undefined }));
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
      fingerprints: all.map((f) => f.fingerprint),
    };
  });
  const rows = [...code, ...packages].map((r) => JSON.stringify(r));
  const head = JSON.stringify({ run, other, tools: tools.map((t) => ({ tool: t.tool, status: t.status, detail: t.status === "ran" ? undefined : t.detail })), uncovered });
  // The list comes last and one to a line: output cut short still shows the coverage.
  return `${head.slice(0, -1)},"failing":[${rows.map((r) => `\n${r}`).join(",")}]}`;
}
