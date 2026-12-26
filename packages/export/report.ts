/**
 * One self-contained HTML file for a customer or an auditor.
 * Every string in the run is hostile: invisible characters are stripped, secrets are
 * redacted, then the rest is escaped. The file loads nothing and has no script.
 */
import { redact } from "../agent/context.ts";
import { isActive, type Decision } from "../core/gate.ts";
import { groupDependencies, type PackageGroup } from "../core/group.ts";
import type { Verdict } from "../core/store.ts";
import { SEVERITIES, type Finding, type PlanStep, type Severity, type ToolRun } from "../core/types.ts";
import type { RunView } from "../core/view.ts";

const REDACT_WINDOW = 32_000;
const MAX_INLINE = 400;
const MAX_BLOCK = 1_200;
const MAX_FINDINGS = 200;
const MAX_GROUPS = 80;
const MAX_DECISIONS = 200;
const MAX_COVERAGE = 150;

const DAY = 86_400_000;
const STATUSES = ["ran", "partial", "failed", "skipped", "not-applicable"] as const;
const STATUS_ORDER = ["failed", "partial", "skipped", "no result", "unrecognised", "not covered", "ran", "not-applicable"];

// Format and bidi characters can swap what an auditor reads. Strip them before redaction,
// so a token split by an invisible character is still one token.
const UNSAFE = /(?![\n\t])[\p{Cc}\p{Cf}\p{Cs}\p{Default_Ignorable_Code_Point}\u2028\u2029\u2800]/gu;

const DISCLAIMER = "This is evidence from automated scanning. It is not a certification, not a compliance attestation, and not a penetration test.";

const CSP = [
  "default-src 'none'",
  "script-src 'none'",
  "style-src 'unsafe-inline'",
  "img-src 'none'",
  "font-src 'none'",
  "connect-src 'none'",
  "media-src 'none'",
  "object-src 'none'",
  "frame-src 'none'",
  "worker-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
].join("; ");

function clean(value: unknown): string {
  if (typeof value !== "string" || !value) return "";
  const window = value.length > REDACT_WINDOW ? value.slice(0, REDACT_WINDOW) : value;
  return redact(window.replace(UNSAFE, "").split("\n"), new Set()).join("\n");
}

function esc(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

function cut(s: string, max: number): string {
  return s.length > max ? `${s.slice(0, max)}…` : s;
}

/** One line of hostile text, escaped. */
function inline(value: unknown, max = MAX_INLINE): string {
  const flat = clean(value).replace(/[\r\n\t]+/g, " ").replace(/ {2,}/g, " ").trim();
  return esc(cut(flat, max));
}

/** Hostile prose, escaped, newlines kept. */
function block(value: unknown, max = MAX_BLOCK): string {
  return esc(cut(clean(value).trim(), max));
}

function num(n: number): string {
  return String(Math.trunc(n)).replace(/\B(?=(\d{3})+(?!\d))/g, ",");
}

function count(n: number, one: string, many: string): string {
  return `${num(n)} ${n === 1 ? one : many}`;
}

function clockOf(now: Date | undefined): Date {
  return now instanceof Date && !Number.isNaN(now.getTime()) ? now : new Date();
}

function when(value: unknown): string {
  if (typeof value !== "string" || !value.trim()) return "not recorded";
  const t = Date.parse(value);
  if (Number.isNaN(t)) return "unusable date";
  return new Date(t).toISOString().replace("T", " ").replace(/\.\d{3}Z$/, " UTC");
}

function age(value: unknown, now: Date): string {
  if (typeof value !== "string" || !value.trim()) return "not recorded";
  const t = Date.parse(value);
  if (Number.isNaN(t)) return "unusable date";
  const days = Math.floor((now.getTime() - t) / DAY);
  const seen = when(value);
  if (days < 0) return `first seen ${seen}, after this report was generated`;
  if (days === 0) return `same day as this report (first seen ${seen})`;
  return `${count(days, "day", "days")} (first seen ${seen})`;
}

function severityRank(s: unknown): number {
  const i = typeof s === "string" ? SEVERITIES.indexOf(s as Severity) : -1;
  return i === -1 ? SEVERITIES.length : i;
}

function sevName(s: unknown): string {
  return typeof s === "string" && (SEVERITIES as readonly string[]).includes(s) ? s : "unrecognised";
}

function strings(value: unknown, max: number): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((x): x is string => typeof x === "string").slice(0, max);
}

function mapEntries<T>(value: unknown): { entries: [string, T][]; badKeys: number; readable: boolean } {
  if (!(value instanceof Map)) return { entries: [], badKeys: 0, readable: false };
  const entries: [string, T][] = [];
  let badKeys = 0;
  for (const [k, v] of value) {
    if (typeof k !== "string") badKeys++;
    else entries.push([k, v as T]);
  }
  return { entries, badKeys, readable: true };
}

interface CovRow {
  status: string;
  gap: boolean;
  tool: string;
  domain: string;
  detail: string;
}

function coverageRows(tools: unknown, steps: unknown, uncovered: unknown): { rows: CovRow[]; readable: boolean } {
  const rows: CovRow[] = [];
  let readable = true;
  const toolList = Array.isArray(tools) ? tools : (readable = false, []);
  const stepList = Array.isArray(steps) ? steps : (readable = false, []);
  const gaps = Array.isArray(uncovered) ? uncovered : (readable = false, []);
  const seen = new Set<string>();

  for (const raw of toolList) {
    if (!raw || typeof raw !== "object") {
      rows.push({ status: "unrecognised", gap: true, tool: "unreadable", domain: "—", detail: "A tool record could not be read." });
      continue;
    }
    const t = raw as ToolRun;
    const status = typeof t.status === "string" && (STATUSES as readonly string[]).includes(t.status) ? t.status : "unrecognised";
    const name = typeof t.tool === "string" && t.tool ? t.tool : "unnamed";
    if (name !== "unnamed") seen.add(name);
    const ran = status === "ran";
    const n = typeof t.findings === "number" && Number.isFinite(t.findings) && t.findings >= 0 && t.findings < 1e9 ? Math.trunc(t.findings) : -1;
    const parts = ran
      ? [`${n < 0 ? "result count unusable" : count(n, "result", "results")} · ${duration(t.ms)}`]
      : [typeof t.detail === "string" ? t.detail : "", typeof t.problems === "string" && t.problems ? `problem digest ${t.problems}` : ""];
    rows.push({
      status,
      gap: status === "failed" || status === "partial" || status === "skipped" || status === "unrecognised",
      tool: name,
      domain: typeof t.domain === "string" ? t.domain : "—",
      detail: parts.filter(Boolean).join(" · ") || (ran ? "" : "no detail recorded"),
    });
  }

  for (const raw of stepList) {
    if (!raw || typeof raw !== "object") continue;
    const s = raw as PlanStep;
    const name = typeof s.tool === "string" && s.tool ? s.tool : "unnamed";
    if (name !== "unnamed" && seen.has(name)) continue;
    const action = s.action;
    const status = action === "skip" ? "skipped" : action === "not-applicable" ? "not-applicable" : action === "run" ? "no result" : "unrecognised";
    rows.push({
      status,
      gap: status !== "not-applicable",
      tool: name,
      domain: typeof s.domain === "string" ? s.domain : "—",
      detail: typeof s.reason === "string" && s.reason ? s.reason : (status === "no result" ? "The plan said this would run. No result was stored." : "no detail recorded"),
    });
  }

  for (const item of gaps) {
    rows.push({
      status: "not covered",
      gap: true,
      tool: "—",
      domain: "—",
      detail: typeof item === "string" ? item : "An uncovered entry could not be read.",
    });
  }

  rows.sort((a, b) => STATUS_ORDER.indexOf(a.status) - STATUS_ORDER.indexOf(b.status) || a.tool.localeCompare(b.tool));
  return { rows, readable };
}

function duration(ms: unknown): string {
  if (typeof ms !== "number" || !Number.isFinite(ms) || ms < 0) return "duration not recorded";
  if (ms > DAY) return "over 24h";
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return s % 60 ? `${m}m ${s % 60}s` : `${m}m`;
  return `${Math.floor(m / 60)}h ${m % 60}m`;
}

function wellFormedDep(f: Finding): boolean {
  const p = f.package;
  return f.category === "dependency" && !!p && typeof p.name === "string" && typeof p.version === "string"
    && typeof p.ecosystem === "string" && (p.fixed === undefined || typeof p.fixed === "string")
    && typeof f.path === "string" && typeof f.ruleId === "string"
    && (SEVERITIES as readonly string[]).includes(f.severity)
    && (f.epss === undefined || (typeof f.epss === "number" && Number.isFinite(f.epss)));
}

function forGroup(f: Finding): Finding {
  return { ...f, kev: f.kev === true ? true : undefined, context: typeof f.context === "string" ? f.context : undefined };
}

function decisionOf(value: unknown): Decision | undefined {
  if (!value || typeof value !== "object") return undefined;
  const d = value as Decision;
  if (d.kind !== "accepted" && d.kind !== "false_positive" && d.kind !== "revoked") return undefined;
  if (typeof d.reason !== "string" || typeof d.by !== "string" || typeof d.at !== "string") return undefined;
  if (d.expires !== undefined && typeof d.expires !== "string") return undefined;
  return d;
}

function isExpired(d: Decision, now: Date): boolean {
  if (d.kind === "revoked" || !d.expires) return false;
  const t = Date.parse(d.expires);
  return !Number.isNaN(t) && t <= now.getTime();
}

function decisionState(d: Decision, now: Date, inThisRun: boolean): string {
  // Copy first: isActive is a type predicate, so the false branch would narrow d to never.
  const kind = d.kind;
  const expires = d.expires;
  if (isActive(d, now)) return "Active";
  if (kind === "revoked") return "Revoked";
  if (expires && Number.isNaN(Date.parse(expires))) return inThisRun ? "Expiry unusable. Not applied. Counted as open." : "Expiry unusable. Not applied.";
  if (expires) return inThisRun ? "Expired. Counted as open again." : "Expired. Finding not in this run.";
  return "Not active";
}

function findingSort(a: Finding, b: Finding): number {
  return severityRank(a.severity) - severityRank(b.severity)
    || Number(b.kev === true) - Number(a.kev === true)
    || (typeof b.epss === "number" && Number.isFinite(b.epss) ? b.epss : -1) - (typeof a.epss === "number" && Number.isFinite(a.epss) ? a.epss : -1)
    || String(a.path ?? "").localeCompare(String(b.path ?? ""))
    || (typeof a.line === "number" ? a.line : 0) - (typeof b.line === "number" ? b.line : 0)
    || String(a.ruleId ?? "").localeCompare(String(b.ruleId ?? ""));
}

function marks(f: { kev?: boolean; epss?: number }): string {
  const out: string[] = [];
  if (f.kev === true) out.push("Known exploited");
  if (f.epss !== undefined) out.push(typeof f.epss === "number" && Number.isFinite(f.epss) && f.epss >= 0 && f.epss <= 1 ? `EPSS ${(f.epss * 100).toFixed(1)}%` : "EPSS unusable");
  return out.join(" · ");
}

function where(f: Finding): string {
  const path = inline(f.path, 300) || "path not recorded";
  const line = typeof f.line === "number" && Number.isFinite(f.line)
    ? `:${Math.trunc(f.line)}${typeof f.endLine === "number" && Number.isFinite(f.endLine) && Math.trunc(f.endLine) !== Math.trunc(f.line) ? `–${Math.trunc(f.endLine)}` : ""}`
    : "";
  return `${path}${line}`;
}

function verdictBlock(v: unknown): string {
  if (!v || typeof v !== "object") return `<p class="opinion">Model opinion, not a human decision: stored, but could not be read.</p>`;
  const verdict = v as Verdict;
  const known = verdict.verdict === "true_positive" || verdict.verdict === "false_positive" || verdict.verdict === "needs_review";
  const label = known ? inline(verdict.verdict).replaceAll("_", " ") : `${inline(verdict.verdict) || "empty"} (unrecognised value)`;
  const quotes = Array.isArray(verdict.evidence) ? verdict.evidence.filter((e) => e && typeof e === "object").slice(0, 2) : [];
  const extra = Array.isArray(verdict.evidence) ? Math.max(0, verdict.evidence.length - quotes.length) : 0;
  const quoted = quotes.map((e) => {
    const file = inline(e.file, 200) || "file not recorded";
    const line = typeof e.line === "number" && Number.isFinite(e.line) ? `:${Math.trunc(e.line)}` : "";
    return `<li><span class="muted">${file}${line}</span> ${block(e.quote, 180) || "(empty quote)"}</li>`;
  }).join("");
  return `<div class="opinion">
<p><strong>Model opinion, not a human decision:</strong> ${label}.${verdict.model ? ` Model ${inline(verdict.model, 120)}.` : ""}${verdict.at ? ` ${when(verdict.at)}.` : ""}</p>
${block(verdict.reasoning) ? `<p class="prose">${block(verdict.reasoning)}</p>` : `<p class="muted">No reasoning was stored.</p>`}
${verdict.override ? `<p>Saber overrode this opinion: ${block(verdict.override, 400)}</p>` : ""}
${quoted ? `<ul class="quotes">${quoted}</ul>` : ""}
${extra ? `<p class="muted">${count(extra, "more quote", "more quotes")} omitted from this report.</p>` : ""}
<p class="muted">Prompt ${inline(verdict.promptVersion, 80) || "not recorded"} · context ${inline(verdict.contextHash, 80) || "not recorded"}</p>
</div>`;
}

function findingBlock(f: Finding, now: Date, firstSeen: Map<string, string> | undefined, verdict: unknown, secret: boolean): string {
  const sev = sevName(f.severity);
  const sevLabel = sev === "unrecognised" && typeof f.severity === "string" && f.severity ? `unrecognised (${inline(f.severity, 40)})` : sev;
  const flag = marks(f);
  const tools = strings(f.tools, 8).map((t) => inline(t, 80)).filter(Boolean);
  const moreTools = Array.isArray(f.tools) ? Math.max(0, f.tools.length - tools.length) : 0;
  const bits = [where(f)];
  if (!secret && f.cwe) bits.push(inline(f.cwe, 40));
  if (f.ruleId) bits.push(inline(f.ruleId, 120));
  const aliases = secret ? [] : strings(f.aliases, 6).map((a) => inline(a, 40)).filter(Boolean);
  if (aliases.length) bits.push(aliases.join(", "));
  if (tools.length) bits.push(tools.join(" + ") + (moreTools ? ` and ${num(moreTools)} more` : ""));
  const title = secret ? "Possible secret — value omitted" : (inline(f.title, 300) || "No title recorded");
  return `<article class="finding">
<h3><span class="sev sev-${sev}">${sevLabel}</span> ${title}</h3>
<p class="loc">${bits.join(" · ")}${flag ? ` · ${flag}` : ""}</p>
<p class="muted">Fingerprint ${inline(f.fingerprint, 80) || "not recorded"}${f.context ? ` · ${inline(f.context, 80)}` : ""} · Age ${age(firstSeen?.get(String(f.fingerprint)), now)}</p>
${secret ? `<p class="muted">The secret value is not included. A model opinion on a secret finding is not copied here.</p>` : verdict ? verdictBlock(verdict) : `<p class="muted">No model opinion recorded.</p>`}
</article>`;
}

function gapSentence(rows: CovRow[]): string {
  const n = (s: string) => rows.filter((r) => r.status === s).length;
  const parts: string[] = [];
  const add = (k: number, one: string, many: string) => { if (k) parts.push(count(k, one, many)); };
  add(n("failed"), "check failed", "checks failed");
  add(n("partial"), "check was partial", "checks were partial");
  add(n("skipped"), "check was skipped", "checks were skipped");
  add(n("no result"), "planned check has no result", "planned checks have no result");
  add(n("unrecognised"), "check has an unusable status", "checks have an unusable status");
  add(n("not covered"), "area was not covered", "areas were not covered");
  if (!rows.some((r) => r.status === "ran" || r.status === "failed" || r.status === "partial")) parts.push("no scanner recorded a completed run");
  if (parts.length < 2) return parts[0] ?? "";
  if (parts.length === 2) return `${parts[0]} and ${parts[1]}`;
  return `${parts.slice(0, -1).join(", ")}, and ${parts.at(-1)}`;
}

function countsBySeverity(findings: Finding[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const s of SEVERITIES) out[s] = 0;
  out.unrecognised = 0;
  for (const f of findings) out[sevName(f.severity)]++;
  return out;
}

function severityLine(counts: Record<string, number>): string {
  const parts = SEVERITIES.map((s) => `<li><span class="sev sev-${s}">${s}</span> ${num(counts[s] ?? 0)}</li>`);
  if (counts.unrecognised) parts.push(`<li><span class="sev sev-unrecognised">unrecognised</span> ${num(counts.unrecognised)}</li>`);
  return `<ul class="counts">${parts.join("")}</ul>`;
}

function omittedBySeverity(findings: Finding[]): string {
  const c = countsBySeverity(findings);
  const parts = [...SEVERITIES, "unrecognised" as const].filter((s) => c[s]).map((s) => `${num(c[s])} ${s}`);
  return parts.join(", ");
}

const CSS = `
:root { color-scheme: light; --ink: #1c1917; --muted: #57534e; --line: #e7e5e4; --paper: #fff; }
* { box-sizing: border-box; }
html { background: #e7e5e4; }
body { margin: 24px auto; max-width: 880px; padding: 0 0 40px; color: var(--ink); background: var(--paper); font: 14px/1.45 system-ui, "Segoe UI", sans-serif; }
.letterhead { display: flex; justify-content: space-between; align-items: baseline; gap: 16px; background: #1c1917; color: #fafaf9; padding: 12px 22px; }
.letterhead strong { font-size: 15px; letter-spacing: 0.14em; font-weight: 700; }
.letterhead span { font-size: 12px; letter-spacing: 0.04em; text-transform: uppercase; color: #d6d3d1; }
main { padding: 22px 28px 8px; }
h1 { font-size: 22px; line-height: 1.2; margin: 0 0 6px; letter-spacing: -0.02em; }
h2 { font-size: 16px; margin: 26px 0 8px; }
h3 { font-size: 14px; margin: 0 0 2px; font-weight: 600; }
h3.group { margin: 16px 0 0; font-size: 12px; letter-spacing: 0.06em; text-transform: uppercase; color: var(--muted); }
p { margin: 6px 0; }
a { color: inherit; }
nav { display: flex; flex-wrap: wrap; gap: 6px 14px; margin: 14px 0; font-size: 13px; }
nav a { color: #1d4ed8; }
.disclaimer { margin: 0 0 14px; }
dl { display: grid; grid-template-columns: 9.5rem 1fr; gap: 3px 12px; margin: 0; }
dt { color: var(--muted); }
dd { margin: 0; overflow-wrap: anywhere; }
.banner { border: 1px solid #e7e5e4; border-left: 6px solid #44403c; background: #fafaf9; padding: 10px 14px; margin: 16px 0 8px; }
.banner h2 { margin: 0 0 4px; font-size: 16px; }
.banner.incomplete { border-color: #fecaca; border-left-color: #b91c1c; background: #fef2f2; }
.banner.open { border-color: #fed7aa; border-left-color: #c2410c; background: #fff7ed; }
.banner p { margin: 0; }
.banner p + p { margin-top: 6px; }
.counts { display: flex; flex-wrap: wrap; gap: 4px 14px; list-style: none; padding: 8px 0 0; margin: 0; font-variant-numeric: tabular-nums; }
table { width: 100%; border-collapse: collapse; margin: 8px 0 4px; }
th, td { padding: 5px 8px; border-bottom: 1px solid var(--line); text-align: left; vertical-align: top; overflow-wrap: anywhere; }
th { font-size: 11px; letter-spacing: 0.04em; text-transform: uppercase; color: var(--muted); font-weight: 600; }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
td.status { white-space: nowrap; }
.finding { border-top: 1px solid var(--line); padding: 8px 0; }
.loc, .muted, .opinion .muted { color: var(--muted); }
.loc { margin: 0; font-size: 12.5px; overflow-wrap: anywhere; }
.sev { font-size: 11px; font-weight: 700; letter-spacing: 0.04em; text-transform: uppercase; white-space: nowrap; }
.sev-critical { color: #9f1239; }
.sev-high { color: #c2410c; }
.sev-medium { color: #a16207; }
.sev-low { color: #3f6212; }
.sev-info, .sev-unrecognised { color: #44403c; }
.opinion { margin: 4px 0 0; padding: 6px 0 0 10px; border-left: 2px solid #d6d3d1; }
.opinion p { margin: 2px 0; }
.prose { white-space: pre-wrap; overflow-wrap: anywhere; }
.quotes { margin: 4px 0; padding-left: 18px; }
code { font-family: ui-monospace, "Segoe UI Mono", monospace; font-size: 0.92em; }
ul.limits { margin: 6px 0; padding-left: 18px; }
ul.limits li { margin: 4px 0; }
footer { margin: 28px 28px 0; padding-top: 10px; border-top: 1px solid var(--line); color: var(--muted); font-size: 12px; }
@page {
  size: A4;
  margin: 14mm 14mm 18mm;
  @bottom-left { content: "Saber scan evidence — not a certification, compliance attestation, or penetration test"; font-family: system-ui, sans-serif; font-size: 8pt; color: #57534e; }
  @bottom-right { content: counter(page); font-family: system-ui, sans-serif; font-size: 8pt; color: #57534e; }
}
@media print {
  html, body { background: #fff; }
  body { margin: 0; max-width: none; padding: 0; font-size: 10pt; }
  main, footer { padding-left: 0; padding-right: 0; margin-left: 0; margin-right: 0; }
  nav { display: none; }
  h2, h3 { break-after: avoid; }
  .finding, tr, .banner, dl, .opinion { break-inside: avoid; }
  thead { display: table-header-group; }
  .letterhead, .banner, .sev { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  a { text-decoration: none; }
}
`.trim();

function errorPage(reason: string): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="${CSP}">
<title>Saber scan report</title>
<style>${CSS}</style>
</head>
<body>
<header class="letterhead"><strong>SABER</strong><span>Scan evidence</span></header>
<main>
<h1>Scan report</h1>
<p class="disclaimer">${DISCLAIMER}</p>
<section id="summary"><div class="banner incomplete" data-status="incomplete"><h2>Report incomplete</h2><p>This cannot be read as a clean result. ${esc(reason)}</p></div></section>
</main>
</body>
</html>
`;
}

export function toHtml(view: RunView, now?: Date): string {
  if (!view || typeof view !== "object" || !view.run || typeof view.run !== "object") return errorPage("The run was missing.");
  const clock = clockOf(now);
  const generated = when(clock.toISOString());
  const run = view.run;
  const target = inline(run.target, 500) || "not recorded";
  const runId = typeof run.id === "number" && Number.isInteger(run.id) && run.id >= 0 ? String(run.id) : "unusable";
  const plan = run.plan && typeof run.plan === "object" ? run.plan : undefined;
  const planHash = inline(plan?.hash, 80) || "not recorded";
  const intel = plan?.intel && typeof plan.intel === "object" ? plan.intel : undefined;
  const intelText = intel
    ? `KEV catalog ${inline(intel.kevVersion, 80) || "not recorded"} · EPSS model ${inline(intel.epssModel, 80) || "not recorded"} · EPSS scores ${when(intel.epssDate)}`
    : "not recorded with this run";

  const findings = Array.isArray(view.findings) ? view.findings.filter((f): f is Finding => !!f && typeof f === "object") : [];
  const findingsReadable = Array.isArray(view.findings);
  const badFindings = findingsReadable ? view.findings.length - findings.length : 0;

  const verdicts = mapEntries<unknown>(view.verdicts);
  const verdictMap = new Map(verdicts.entries);
  const decisions = mapEntries<unknown>(view.decisions);
  const seen = mapEntries<unknown>(view.firstSeen);
  const firstSeen = new Map([...seen.entries].filter((e): e is [string, string] => typeof e[1] === "string"));

  const parsed = new Map<string, Decision | undefined>();
  let badDecisions = decisions.badKeys;
  for (const [fp, raw] of decisions.entries) {
    const d = decisionOf(raw);
    parsed.set(fp, d);
    if (!d) badDecisions++;
  }

  const active = (fp: string) => isActive(parsed.get(fp), clock);
  const open = findings.filter((f) => !active(String(f.fingerprint)));
  const decided = findings.filter((f) => active(String(f.fingerprint)));
  const expiredOpen = findings.filter((f) => {
    const d = parsed.get(String(f.fingerprint));
    return !!d && isExpired(d, clock);
  });

  const { rows, readable: coverageReadable } = coverageRows(run.tools, plan?.steps, plan?.uncovered);
  const coverageIncomplete = !coverageReadable || rows.some((r) => r.gap) || !rows.some((r) => r.status === "ran");

  const shownRows = rows.slice(0, MAX_COVERAGE);
  const omittedRows = rows.length - shownRows.length;

  let groups: PackageGroup[] = [];
  let grouped = false;
  try {
    groups = groupDependencies(open.filter(wellFormedDep).map(forGroup));
    grouped = true;
  } catch {
    grouped = false;
  }
  const listed = (grouped ? open.filter((f) => !wellFormedDep(f)) : open).slice().sort(findingSort);
  const shownFindings = listed.slice(0, MAX_FINDINGS);
  const omittedFindings = listed.slice(MAX_FINDINGS);
  const depAdvisories = groups.reduce((n, g) => n + g.count, 0);
  const shownGroups = groups.slice(0, MAX_GROUPS);
  const omittedGroups = groups.length - shownGroups.length;

  const counts = countsBySeverity(open);
  const gaps = gapSentence(rows);
  let heading: string;
  let body: string;
  let status: "incomplete" | "open" | "none";
  if (!findingsReadable || !coverageReadable || !decisions.readable) {
    status = "incomplete";
    heading = "Not a closed result";
    body = "This cannot be read as a clean result. Stored findings, coverage or decisions could not be read, so an empty list would not mean the target was checked.";
  } else if (coverageIncomplete) {
    status = "incomplete";
    heading = "Coverage incomplete";
    const recorded = open.length
      ? `${count(open.length, "open finding was", "open findings were")} recorded in what did run.`
      : "No findings were recorded in what did run.";
    body = `This scan cannot be read as a clean result. ${gaps || "Coverage is not complete"}. ${recorded}`;
  } else if (open.length) {
    status = "open";
    heading = count(open.length, "open finding", "open findings");
    body = `No check failed, was skipped, or was left uncovered. ${count(open.length, "finding is", "findings are")} still open. ${DISCLAIMER}`;
  } else {
    status = "none";
    heading = "No open findings recorded";
    body = `No check failed, was skipped, or was left uncovered. The tools reported no open findings in what they covered. That is not a statement that the target is secure. ${DISCLAIMER}`;
  }

  const expiredNote = expiredOpen.length
    ? ` ${count(expiredOpen.length, "decision has", "decisions have")} expired, so ${expiredOpen.length === 1 ? "that finding is" : "those findings are"} open again.`
    : "";
  const decidedNote = decided.length
    ? ` ${count(decided.length, "finding is", "findings are")} covered by an active decision and ${decided.length === 1 ? "is" : "are"} not in the open list.`
    : "";
  const capNote = omittedFindings.length
    ? ` The detail list shows ${num(shownFindings.length)} of ${num(listed.length)} non-dependency findings. ${count(omittedFindings.length, "finding", "findings")} omitted from this report (${omittedBySeverity(omittedFindings)}). Omitted findings are still open.`
    : "";

  const coverageTable = shownRows.length
    ? `<table>
<thead><tr><th>Status</th><th>Tool</th><th>Domain</th><th>Detail</th></tr></thead>
<tbody>
${shownRows.map((r) => `<tr><td class="status">${inline(r.status)}</td><td>${inline(r.tool, 80)}</td><td>${inline(r.domain, 40)}</td><td>${r.status === "not covered" || r.status === "unrecognised" ? block(r.detail, 400) : inline(r.detail, 400)}</td></tr>`).join("\n")}
</tbody>
</table>`
    : `<p>No coverage was recorded.</p>`;

  const bySeverity = SEVERITIES.map((s) => {
    const items = shownFindings.filter((f) => f.severity === s);
    return items.length ? `<h3 class="group">${s} · ${num(items.length)} listed</h3>\n${items.map((f) => {
      const fp = String(f.fingerprint ?? "");
      const secret = f.category === "secret";
      return findingBlock(f, clock, seen.readable ? firstSeen : undefined, secret ? undefined : verdictMap.get(fp), secret);
    }).join("\n")}` : "";
  }).join("\n");
  const unknownShown = shownFindings.filter((f) => sevName(f.severity) === "unrecognised");

  const depRows = shownGroups.map((g) => {
    const flag = marks(g);
    const fix = g.fixed ? `Upgrade to ${inline(g.fixed, 80)} or later` : "No fixed version listed";
    return `<tr>
<td><span class="sev sev-${sevName(g.severity)}">${esc(sevName(g.severity))}</span></td>
<td>${inline(g.name, 160)} <span class="muted">${inline(g.version, 80)}</span><div class="muted">${inline(g.ecosystem, 40)}${flag ? ` · ${flag}` : ""}</div></td>
<td>${inline(g.path, 200)}${g.context ? `<div class="muted">${inline(g.context, 80)}</div>` : ""}</td>
<td class="num">${num(g.count)}<div class="muted">${inline(g.example, 80)}</div></td>
<td>${fix}</td>
</tr>`;
  }).join("\n");

  const decisionRows = [...parsed.entries()].map(([fp, d]) => ({ fp, d }));
  const inRun = new Set(findings.map((f) => String(f.fingerprint)));
  const rankDecision = (d: Decision | undefined, fp: string) => {
    if (!d) return 4;
    const kind = d.kind;
    if (isExpired(d, clock) && inRun.has(fp)) return 0;
    if (isActive(d, clock)) return 1;
    if (kind === "revoked") return 2;
    return 3;
  };
  decisionRows.sort((a, b) => rankDecision(a.d, a.fp) - rankDecision(b.d, b.fp) || String(b.d?.at ?? "").localeCompare(String(a.d?.at ?? "")));
  const shownDecisions = decisionRows.slice(0, MAX_DECISIONS);
  const omittedDecisions = decisionRows.length - shownDecisions.length;
  const activeN = decisionRows.filter((r) => r.d && isActive(r.d, clock)).length;
  const expiredN = decisionRows.filter((r) => r.d && isExpired(r.d, clock)).length;
  const revokedN = decisionRows.filter((r) => r.d?.kind === "revoked").length;

  const decisionHtml = shownDecisions.map(({ fp, d }) => {
    const related = findings.filter((f) => String(f.fingerprint) === fp);
    const title = related[0] ? (related[0].category === "secret" ? "Possible secret — value omitted" : inline(related[0].title, 120)) : "Not in this run";
    if (!d) return `<article class="finding"><h3><code>${inline(fp, 80)}</code> Not applied</h3><p>${title}. Could not be read, so it was not applied. ${inRun.has(fp) ? "The finding stays open." : ""}</p></article>`;
    const state = decisionState(d, clock, inRun.has(fp));
    const kind = d.kind === "accepted" ? "Accepted risk" : d.kind === "false_positive" ? "False positive" : "Revoked";
    return `<article class="finding">
<h3><code>${inline(fp, 80)}</code> ${state}</h3>
<p>${title}</p>
<p class="muted">${kind} · ${inline(d.by, 80) || "name not recorded"} · ${when(d.at)} · expiry ${d.expires ? when(d.expires) : "none"}</p>
<p class="prose">${block(d.reason, 400) || "No reason recorded."}</p>
</article>`;
  }).join("\n");

  const steps = Array.isArray(plan?.steps) ? plan.steps : [];
  const versionRows = steps.map((raw) => {
    if (!raw || typeof raw !== "object") return "";
    const s = raw as PlanStep;
    return `<tr><td>${inline(s.tool, 80)}</td><td>${inline(s.action, 40)}</td><td><code>${inline(s.image, 200) || "not recorded"}</code></td></tr>`;
  }).filter(Boolean);
  const sboms = Array.isArray(view.sboms) ? view.sboms : [];
  const sbomNames = sboms.map((s) => s && typeof s === "object" ? inline(s.tool, 80) : "").filter(Boolean);

  const unreadable: string[] = [];
  if (!findingsReadable) unreadable.push("findings");
  if (!coverageReadable) unreadable.push("coverage");
  if (!verdicts.readable) unreadable.push("model opinions");
  if (!decisions.readable) unreadable.push("decisions");
  if (!seen.readable) unreadable.push("first-seen dates");
  if (badFindings) unreadable.push(`${count(badFindings, "finding record", "finding records")} that could not be read`);
  if (badDecisions) unreadable.push(`${count(badDecisions, "decision", "decisions")} that could not be read and were not applied`);
  if (verdicts.badKeys) unreadable.push(`${count(verdicts.badKeys, "model opinion", "model opinions")} with an unusable id`);

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="${CSP}">
<title>Saber scan report</title>
<style>${CSS}</style>
</head>
<body>
<header class="letterhead"><strong>SABER</strong><span>Scan evidence</span></header>
<main>
<h1>Scan report</h1>
<p class="disclaimer">${DISCLAIMER} It can be filed with a SOC 2 or ISO 27001 workpaper. It is not itself an attestation.</p>
<nav>
<a href="#summary">Summary</a>
<a href="#coverage">Coverage</a>
<a href="#open-findings">Open findings</a>
<a href="#dependencies">Dependencies</a>
<a href="#decisions">Decisions</a>
<a href="#versions">Versions</a>
<a href="#limitations">Limitations</a>
</nav>
<dl>
<dt>Target</dt><dd>${target}</dd>
<dt>Scan started</dt><dd>${when(run.startedAt)}</dd>
<dt>Report generated</dt><dd>${generated}</dd>
<dt>Run</dt><dd>${runId}</dd>
<dt>Plan</dt><dd><code>${planHash}</code></dd>
<dt>Exploit data</dt><dd>${intelText}</dd>
<dt>Scanners</dt><dd>${versionRows.length ? `${count(versionRows.length, "tool", "tools")} on this plan. Image pins are under Tool and data versions.` : "No image pins were recorded on the plan."}</dd>
</dl>
<section id="summary">
<div class="banner ${status}" data-status="${status}">
<h2>${heading}</h2>
<p>${body}</p>
${(expiredNote || decidedNote || capNote) ? `<p>${expiredNote.trim()}${decidedNote}${capNote}</p>` : ""}
${findingsReadable ? severityLine(counts) : ""}
</div>
${unreadable.length ? `<p>Could not read: ${unreadable.join("; ")}. Nothing unreadable was treated as clean.</p>` : ""}
</section>
<section id="coverage">
<h2>Coverage</h2>
<p>${coverageIncomplete ? "What did not run is listed first. A gap here means that area is unchecked, not clean." : "No failed, skipped or uncovered check was recorded."}</p>
${coverageTable}
${omittedRows ? `<p>${count(omittedRows, "coverage row", "coverage rows")} omitted from this report. The summary counts include them.</p>` : ""}
</section>
<section id="open-findings">
<h2>Open findings</h2>
<p>${!findingsReadable ? "Findings could not be read. They are not shown as absent." : listed.length ? `${count(listed.length, "open finding", "open findings")} other than grouped dependency advisories.` : coverageIncomplete ? "No findings were recorded outside the dependency groups. That is not a clean result: see Coverage." : "No open findings outside the dependency groups."}${grouped && depAdvisories ? ` ${count(depAdvisories, "dependency advisory is", "dependency advisories are")} listed under Dependency upgrades and not repeated here.` : ""}${!grouped ? " Dependency grouping failed. Advisories are listed here and were not dropped." : ""}</p>
${omittedFindings.length ? `<p>${count(omittedFindings.length, "open finding", "open findings")} omitted from this report (${omittedBySeverity(omittedFindings)}), highest severity listed first. Omitted findings are still open and are included in the counts above.</p>` : ""}
${shownFindings.length ? bySeverity : ""}
${unknownShown.length ? `<h3 class="group">Unrecognised severity · ${num(unknownShown.length)} listed</h3>\n${unknownShown.map((f) => findingBlock(f, clock, seen.readable ? firstSeen : undefined, f.category === "secret" ? undefined : verdictMap.get(String(f.fingerprint)), f.category === "secret")).join("\n")}` : ""}
</section>
<section id="dependencies">
<h2>Dependency upgrades</h2>
<p>One upgrade often clears several advisories, so packages are grouped. Only open advisories are listed.${decided.some((f) => f.category === "dependency") ? ` ${count(decided.filter((f) => f.category === "dependency").length, "advisory is", "advisories are")} covered by an active decision and not listed here.` : ""}</p>
${groups.length ? `<p>${count(depAdvisories, "advisory", "advisories")} in ${count(groups.length, "package", "packages")}.</p>
<table>
<thead><tr><th>Worst</th><th>Package</th><th>Manifest</th><th class="num">Advisories</th><th>Fix</th></tr></thead>
<tbody>
${depRows}
</tbody>
</table>` : grouped ? `<p>${coverageIncomplete ? "No open dependency advisories were recorded. That does not clear packages a skipped check would have seen." : "No open dependency advisories."}</p>` : `<p>Dependency grouping failed. Advisories are listed under Open findings and were not dropped.</p>`}
${omittedGroups ? `<p>${count(omittedGroups, "package group", "package groups")} omitted from this report. Advisory totals above include them.</p>` : ""}
</section>
<section id="decisions">
<h2>Decisions register</h2>
<p>Latest decision on each finding. Earlier decisions stay in the Saber store and are not repeated here. The name is a label the operator recorded, not an authenticated identity.${decisionRows.length ? ` ${count(activeN, "active", "active")}, ${count(expiredN, "expired", "expired")}, ${count(revokedN, "revoked", "revoked")}.` : ""} An expired decision does not keep a finding closed.</p>
${shownDecisions.length ? decisionHtml : `<p>No decisions recorded for this target.</p>`}
${omittedDecisions ? `<p>${count(omittedDecisions, "decision", "decisions")} omitted from this report. The counts above include them.</p>` : ""}
</section>
<section id="versions">
<h2>Tool and data versions</h2>
<p>Plan <code>${planHash}</code> covers the tool set and the locked images, files and rules for this run. Asset checksums are not copied here; the plan hash is the reference. Exploit data: ${intelText}.</p>
${versionRows.length ? `<table>
<thead><tr><th>Tool</th><th>Plan</th><th>Image</th></tr></thead>
<tbody>
${versionRows.join("\n")}
</tbody>
</table>` : `<p>No scanner image pins were stored on this plan.</p>`}
<p>${sbomNames.length ? `Software bills of materials were stored for ${sbomNames.join(", ")}. Their contents are not included.` : "No software bill of materials was stored with this run."}</p>
</section>
<section id="limitations">
<h2>Limitations</h2>
<ul class="limits">
<li>${DISCLAIMER} It does not by itself satisfy SOC 2, ISO 27001, or any other control.</li>
<li>Scanners report known patterns and published advisories. They do not prove that other weaknesses are absent.</li>
<li>A check that failed, was skipped, or was not covered did not clear that area. See Coverage. Absence of a finding is not evidence of absence.</li>
<li>A model opinion is a model's judgement of code it was shown. It is not a human decision, not a finding of fact, and not an attestation.</li>
<li>Secret values are left out. Common token shapes are redacted on a best-effort basis, which can miss unusual formats. A leaked secret still needs to be rotated.</li>
<li>Test, example and vendored code is ranked down, not removed. A source scan does not cover git history, installed dependencies, or a running system. Those limits appear under Coverage when this run recorded them.</li>
<li>Ages, and whether a decision has expired, are calculated as of ${generated}, not as of the scan.</li>
<li>When a run is large, detail rows are capped and the number omitted is stated. Omitted rows are not resolved. Raw scanner output, command arguments and software bills of materials are not copied into this file.</li>
</ul>
</section>
</main>
<footer>
<p>End of report. Run ${runId} · plan ${planHash} · generated ${generated}. ${DISCLAIMER}</p>
</footer>
</body>
</html>
`;
}
