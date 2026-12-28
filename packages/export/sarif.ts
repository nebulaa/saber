/** SARIF 2.1.0 that GitHub code scanning accepts. Pure over the view and `now`. */
import { isActive } from "../core/gate.ts";
import { rank } from "../core/findings.ts";
import type { RunView } from "../core/view.ts";
import type { Finding, Severity, ToolRun, ToolStatus } from "../core/types.ts";
import { SEVERITIES } from "../core/types.ts";

const LEVEL: Record<Severity, "none" | "note" | "warning" | "error"> = {
  critical: "error", high: "error", medium: "warning", low: "note", info: "none",
};
// GitHub maps this string, not result.level, onto critical/high/medium/low.
const SECURITY_SEVERITY: Record<Severity, string> = {
  critical: "9.0", high: "7.0", medium: "4.0", low: "3.0", info: "0.0",
};
const GAPS = new Set<ToolStatus>(["failed", "partial", "skipped"]);

const controls = /[\u0000-\u001F\u007F-\u009F]/g;

/** Identifiers and paths: drop control characters, do not turn them into spaces. */
const atom = (value: unknown): string => (typeof value === "string" ? value : "").replace(controls, "").trim();

/** Prose: a control character must not glue two words together or break a line. */
function human(value: unknown, fallback: string): string {
  const text = (typeof value === "string" ? value : "").replace(controls, " ").replace(/\s+/g, " ").trim();
  return text || fallback;
}

function severityOf(value: string): Severity {
  return (SEVERITIES as string[]).includes(value) ? value as Severity : "medium";
}

function dateTime(value: string | undefined): string | undefined {
  if (!value || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/.test(value)) return;
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? undefined : new Date(parsed).toISOString();
}

function cweNumber(value: string | undefined): number | undefined {
  const n = Number(/^CWE-(\d+)$/i.exec(atom(value ?? ""))?.[1]);
  return Number.isInteger(n) && n >= 1 ? n : undefined;
}

/**
 * GitHub resolves alerts against the repository. Absolute container paths and `..`
 * would point at the wrong file, or outside the repo. Segments are encoded so a
 * space or `#` cannot split the URI.
 */
function artifactUri(path: string, target: string): string {
  let p = atom(path).replace(/\\/g, "/");
  if (/^https?:\/\//i.test(p)) {
    try {
      return new URL(p).toString();
    } catch {
      // Not a URL after all; treat it as a path.
    }
  }
  p = p.replace(/^file:\/\//, "");
  if (p === "/src" || p === "/src/") p = "";
  else if (p.startsWith("/src/")) p = p.slice("/src/".length);
  const root = atom(target).replace(/\\/g, "/").replace(/^\.\//, "").replace(/\/+$/, "");
  if (root && (p === root || p.startsWith(`${root}/`))) p = p.slice(root.length).replace(/^\//, "");
  p = p.replace(/^\.\//, "").replace(/^\/+/, "");
  const segments = p.split("/").filter((s) => s !== "" && s !== "." && s !== "..");
  // GitHub requires a uri. A finding with no file still needs a location.
  if (!segments.length) return "unknown";
  return segments.map((s) => encodeURIComponent(s)).join("/");
}

function lineNumber(value: unknown): number | undefined {
  return typeof value === "number" && Number.isInteger(value) && value >= 1 ? value : undefined;
}

function epssOf(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= 1 ? value : undefined;
}

function gapNotes(view: RunView): { level: "error" | "warning"; message: { text: string }; properties: Record<string, string> }[] {
  const notes = [];
  for (const tool of view.run.tools) {
    if (!GAPS.has(tool.status)) continue;
    const detail = atom(tool.detail);
    const name = atom(tool.tool) || "tool";
    notes.push({
      level: tool.status === "failed" ? "error" as const : "warning" as const,
      message: { text: human(detail ? `${name} ${tool.status}: ${detail}` : `${name} ${tool.status}`, `${name} ${tool.status}`) },
      properties: { "saber:tool": name, "saber:status": tool.status },
    });
  }
  for (const item of view.run.plan.uncovered) {
    const detail = human(item, "");
    if (!detail) continue;
    notes.push({
      level: "warning" as const,
      message: { text: `not covered: ${detail}` },
      properties: { "saber:status": "uncovered" },
    });
  }
  return notes;
}

function toolInvocation(tool: ToolRun, started: string | undefined): object {
  const name = atom(tool.tool) || "tool";
  const invocation: Record<string, unknown> = {
    executionSuccessful: !GAPS.has(tool.status),
    properties: { "saber:tool": name, "saber:status": tool.status },
  };
  if (started) invocation.startTimeUtc = started;
  return invocation;
}

export function toSarif(view: RunView, now: Date = new Date()): object {
  const rules: Record<string, unknown>[] = [];
  const ruleIndex = new Map<string, number>();
  const ruleSeverity = new Map<string, Severity>();
  const ruleCwes = new Map<string, Set<number>>();
  const ruleTitle = new Map<string, string>();
  const ruleCategory = new Map<string, string>();

  for (const finding of view.findings) {
    const id = atom(finding.ruleId).slice(0, 255) || "unknown";
    const severity = severityOf(finding.severity);
    if (!ruleIndex.has(id)) {
      ruleIndex.set(id, rules.length);
      ruleSeverity.set(id, severity);
      ruleCwes.set(id, new Set());
      ruleTitle.set(id, human(finding.title, id));
      ruleCategory.set(id, atom(finding.category) || "security");
      rules.push({});
    } else if (rank(severity) < rank(ruleSeverity.get(id)!)) {
      // One rule, one GitHub score. Use the worst so a lowered copy cannot hide it.
      ruleSeverity.set(id, severity);
      ruleTitle.set(id, human(finding.title, id));
    }
    const cwe = cweNumber(finding.cwe);
    if (cwe) ruleCwes.get(id)!.add(cwe);
  }
  for (const [id, index] of ruleIndex) {
    const severity = ruleSeverity.get(id)!;
    const tags = ["security", ruleCategory.get(id)!];
    for (const cwe of ruleCwes.get(id)!) tags.push(`external/cwe/cwe-${cwe}`);
    const description = { text: ruleTitle.get(id)! };
    rules[index] = {
      id,
      name: id,
      shortDescription: description,
      fullDescription: description,
      help: description,
      defaultConfiguration: { level: LEVEL[severity] },
      properties: { tags: [...new Set(tags)], "security-severity": SECURITY_SEVERITY[severity] },
    };
  }

  const started = dateTime(view.run.startedAt);
  const notes = gapNotes(view);
  const incomplete = notes.length > 0;
  const scan: Record<string, unknown> = {
    // A later tool can succeed while the run is still missing coverage.
    executionSuccessful: !incomplete,
    properties: { "saber:role": "scan" },
  };
  if (started) scan.startTimeUtc = started;
  if (notes.length) scan.toolExecutionNotifications = notes;
  const invocations = [
    scan,
    ...view.run.tools.filter((t) => t.status !== "not-applicable").map((t) => toolInvocation(t, started)),
  ];

  const results = view.findings.map((finding) => result(finding, view, now, ruleIndex));
  const properties: Record<string, string> = {};
  const hash = atom(view.run.plan.hash);
  if (hash) properties["saber:plan"] = hash;
  const intel = view.run.plan.intel;
  if (intel) {
    const kev = atom(intel.kevVersion);
    const model = atom(intel.epssModel);
    const date = atom(intel.epssDate);
    if (kev) properties["saber:kev-version"] = kev;
    if (model) properties["saber:epss-model"] = model;
    if (date) properties["saber:epss-date"] = date;
  }

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: {
        driver: {
          name: "Saber",
          semanticVersion: "0.1.0",
          informationUri: "https://github.com/nebulaa/saber",
          rules,
        },
      },
      automationDetails: { id: "saber/" },
      columnKind: "utf16CodeUnits",
      invocations,
      results,
      ...(Object.keys(properties).length ? { properties } : {}),
    }],
  };
}

function result(finding: Finding, view: RunView, now: Date, ruleIndex: Map<string, number>): object {
  const id = atom(finding.ruleId).slice(0, 255) || "unknown";
  const severity = severityOf(finding.severity);
  const startLine = lineNumber(finding.line) ?? 1;
  const endLine = lineNumber(finding.endLine);
  const fingerprint = atom(finding.fingerprint) || "unknown";
  const region: Record<string, number> = { startLine, startColumn: 1 };
  if (endLine !== undefined && endLine >= startLine) region.endLine = endLine;

  const properties: Record<string, unknown> = {
    "saber:fingerprint": fingerprint,
    "saber:category": atom(finding.category),
    "saber:domain": atom(finding.domain),
  };
  const tools = finding.tools.map(atom).filter(Boolean);
  if (tools.length) properties["saber:tools"] = tools.join(", ");
  if (finding.kev === true) properties["saber:kev"] = true;
  const epss = epssOf(finding.epss);
  if (epss !== undefined) properties["saber:epss"] = epss;
  const context = human(finding.context, "");
  if (context) properties["saber:context"] = context;
  if (finding.package) {
    const name = atom(finding.package.name);
    const version = atom(finding.package.version);
    if (name) properties["saber:package"] = version ? `${name}@${version}` : name;
    const ecosystem = atom(finding.package.ecosystem);
    if (ecosystem) properties["saber:ecosystem"] = ecosystem;
    const fixed = atom(finding.package.fixed);
    if (fixed) properties["saber:fixed"] = fixed;
  }
  const aliases = (finding.aliases ?? []).map(atom).filter(Boolean);
  if (aliases.length) properties["saber:aliases"] = aliases.join(", ");
  const verdict = view.verdicts.get(finding.fingerprint);
  if (verdict) {
    properties["saber:verdict"] = verdict.verdict;
    const reasoning = human(verdict.reasoning, "");
    if (reasoning) properties["saber:verdict:reasoning"] = reasoning;
    const model = atom(verdict.model);
    if (model) properties["saber:verdict:model"] = model;
    const prompt = atom(verdict.promptVersion);
    if (prompt) properties["saber:verdict:prompt"] = prompt;
    const override = human(verdict.override, "");
    if (override) properties["saber:verdict:override"] = override;
    const unresolved = (verdict.unresolved_symbols ?? []).map(atom).filter(Boolean);
    if (unresolved.length) properties["saber:verdict:unresolved"] = unresolved.join(", ");
  }

  const out: Record<string, unknown> = {
    ruleId: id,
    ruleIndex: ruleIndex.get(id) ?? 0,
    level: LEVEL[severity],
    message: { text: human(finding.title, id) },
    locations: [{
      physicalLocation: {
        artifactLocation: { uri: artifactUri(finding.path, view.run.target) },
        region,
      },
    }],
    // GitHub tracks an alert by partialFingerprints. primaryLocationLineHash is the
    // key the upload API uses when it does not compute one from source.
    partialFingerprints: { primaryLocationLineHash: fingerprint, "saber/fingerprint": fingerprint },
    properties,
  };
  const decision = view.decisions.get(finding.fingerprint);
  if (isActive(decision, now)) {
    const reason = human(decision.reason, "");
    const label = decision.kind === "false_positive" ? "false positive" : "accepted risk";
    const suppression: Record<string, unknown> = {
      kind: "external",
      status: "accepted",
      justification: reason ? `${label}: ${reason}` : label,
      properties: { "saber:kind": decision.kind },
    };
    const by = atom(decision.by);
    const at = atom(decision.at);
    if (by) (suppression.properties as Record<string, string>)["saber:by"] = by;
    if (at) (suppression.properties as Record<string, string>)["saber:at"] = at;
    out.suppressions = [suppression];
  }
  return out;
}
