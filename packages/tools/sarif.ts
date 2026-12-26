import type { Category, ParseResult, RawFinding, Severity } from "../core/types.ts";

const LEVEL: Record<string, Severity> = { error: "high", warning: "medium", note: "low", none: "info" };

/** Path inside the container to a path relative to the scanned root. File names are taken literally. */
export const relative = (path: string) => path.replace(/^file:\/\//, "").replace(/^\/?src\//, "").replace(/^\.\//, "");

/** SARIF locations are URIs, so those alone are percent-encoded. */
const fromUri = (uri: string) => {
  try {
    return relative(decodeURIComponent(uri));
  } catch {
    return relative(uri);
  }
};

export function parseSarif(
  raw: string,
  category: Category,
  severity: (result: any, rule: any) => Severity = (r, rule) => LEVEL[r.level ?? rule?.defaultConfiguration?.level ?? "warning"] ?? "medium",
): ParseResult {
  const doc = JSON.parse(raw);
  if (!Array.isArray(doc.runs)) throw new Error("not a SARIF document");
  const findings: RawFinding[] = [];
  const problems: string[] = [];
  for (const run of doc.runs) {
    const rules = new Map<string, any>((run.tool?.driver?.rules ?? []).map((r: any) => [r.id, r]));
    for (const inv of run.invocations ?? []) {
      if (inv.executionSuccessful === false) problems.push("tool reported an unsuccessful execution");
      for (const n of inv.toolExecutionNotifications ?? [])
        if (n.level === "error" || n.level === "warning") problems.push(String(n.message?.text ?? "tool error").split("\n")[0]);
    }
    for (const r of run.results ?? []) {
      const rule = rules.get(r.ruleId);
      const loc = r.locations?.[0]?.physicalLocation;
      if (!loc?.artifactLocation?.uri) continue;
      const cwe = (rule?.properties?.tags ?? []).map((t: string) => /^CWE-\d+/.exec(t)?.[0]).find(Boolean);
      findings.push({
        category,
        ruleId: String(r.ruleId),
        title: String(r.message?.text ?? r.ruleId).split("\n").join(" ").slice(0, 200),
        severity: severity(r, rule),
        cwe,
        path: fromUri(loc.artifactLocation.uri),
        line: loc.region?.startLine,
        endLine: loc.region?.endLine,
      });
    }
  }
  return { findings, problems: [...new Set(problems)] };
}
