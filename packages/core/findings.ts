import { createHash } from "node:crypto";
import { SEVERITIES, type Domain, type Finding, type RawFinding, type Severity } from "./types.ts";

export const rank = (s: Severity) => SEVERITIES.indexOf(s);

/** Tools name the same weakness with a parent or child CWE. */
const SAME_AS: Record<string, string> = { "CWE-95": "CWE-94", "CWE-338": "CWE-330" };

/**
 * Turn per-tool results into one list. Two tools reporting the same weakness on the
 * same line become one finding. Fingerprints survive unrelated line moves.
 *
 * Baselines and risk decisions are keyed by fingerprint, so rule and severity are part
 * of it: a new, worse finding must never inherit the identity of one already excused.
 */
export function merge(
  results: { tool: string; domain: Domain; findings: RawFinding[] }[],
  lineOf: (path: string, line: number) => string,
): Finding[] {
  const merged = new Map<string, Finding>();
  for (const { tool, domain, findings } of results) {
    for (const raw of findings) {
      const f = raw.cwe && SAME_AS[raw.cwe] ? { ...raw, cwe: SAME_AS[raw.cwe] } : raw;
      const what = f.package ? `${f.package.name}@${f.package.version}:${f.ruleId}` : f.category === "dast" ? `${f.cwe}:${f.ruleId}` : (f.cwe ?? `${tool}:${f.ruleId}`);
      const key = [f.category, f.path, f.line ?? "", what].join("|");
      const prev = merged.get(key);
      if (prev) {
        if (!prev.tools.includes(tool)) prev.tools.push(tool);
        if (rank(f.severity) < rank(prev.severity)) prev.severity = f.severity;
        continue;
      }
      merged.set(key, { ...f, tools: [tool], domain, fingerprint: "" });
    }
  }
  const seen = new Map<string, number>();
  const sorted = [...merged.values()].sort(
    (a, b) => rank(a.severity) - rank(b.severity) || a.path.localeCompare(b.path) || (a.line ?? 0) - (b.line ?? 0) || a.ruleId.localeCompare(b.ruleId),
  );
  for (const f of sorted) {
    const text = f.line && !f.package ? lineOf(f.path, f.line).trim() : "";
    const basis = [f.category, f.path, f.package ? `${f.package.name}@${f.package.version}:${f.ruleId}` : f.category === "dast" ? `${f.severity}:${f.ruleId}` : `${f.severity}:${f.cwe ?? ""}:${f.ruleId}`, text].join("|");
    // Identical lines in one file are told apart by order of appearance.
    const n = seen.get(basis) ?? 0;
    seen.set(basis, n + 1);
    f.fingerprint = createHash("sha256").update(`${basis}|${n}`).digest("hex").slice(0, 16);
  }
  return sorted;
}
