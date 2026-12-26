/**
 * What an MCP client may read. The database is opened read-only, only allowed targets
 * are visible, and every string is cleaned before it leaves.
 */
import { existsSync, realpathSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { redact } from "../agent/context.ts";
import { isActive, type Decision } from "../core/gate.ts";
import { groupDependencies } from "../core/group.ts";
import { rank } from "../core/findings.ts";
import { home } from "../core/lock.ts";
import { PREFIXES } from "../core/target.ts";
import type { Verdict } from "../core/store.ts";
import { SEVERITIES, type Finding, type Plan, type Severity, type ToolRun } from "../core/types.ts";

/** `all`, or the exact target keys a client may see. */
export type Allowed = "all" | Set<string>;

/**
 * The key `saber scan` stores for what the user typed. Only source paths touch the
 * filesystem: a file in the current directory must not be able to redirect `image:x`.
 */
function targetKey(input: string): string {
  const prefix = PREFIXES.find((p) => input.startsWith(`${p}:`));
  if (prefix && prefix !== "source") return input;
  if (/^https?:\/\//i.test(input)) return `web:${input}`;
  const path = prefix ? input.slice(prefix.length + 1) : input;
  if (!path) throw new Error(`bad target: ${input}`);
  // A directory that has since been deleted still matches its stored absolute path.
  return existsSync(path) && statSync(path).isDirectory() ? realpathSync(path) : resolve(path);
}

export const targetFilter = (targets: string[]): Set<string> => new Set(targets.map(targetKey));

/** Allowed targets that have no scan yet, so a typo does not look like a clean result. */
export function unmatched(allowed: Allowed): string[] {
  if (allowed === "all") return [];
  const stored = read((db) => new Set(db.prepare("SELECT DISTINCT target FROM runs").all().map((r) => String(r.target))), new Set<string>());
  return [...allowed].filter((t) => !stored.has(t));
}

// Control, format and other invisible characters can hide instructions from a person reading along.
const UNSAFE = /(?![\n\t])[\p{Cc}\p{Cf}\p{Cs}\p{Default_Ignorable_Code_Point}\u2028\u2029\u2800]/gu;
const MAX_TEXT = 2000;

function clean(s: string): string {
  const visible = s.replace(UNSAFE, "\ufffd");
  // Secrets are not stored on purpose, but a title or a model's quote could carry one.
  const safe = redact(visible.split("\n"), new Set()).join("\n");
  return safe.length > MAX_TEXT ? `${safe.slice(0, MAX_TEXT)}…` : safe;
}

/*
 * Stored records are rebuilt field by field. Only values are cleaned, so a key that
 * Saber did not choose (a model can add them to a verdict) must never be copied.
 */
const text = (v: unknown) => (typeof v === "string" ? clean(v) : undefined);
const num = (v: unknown) => (typeof v === "number" ? v : undefined);
const list = (v: unknown): any[] => (Array.isArray(v) ? v : []);
const texts = (v: unknown) => list(v).map((x) => text(x) ?? "");
const json = (s: unknown): any => JSON.parse(String(s)) ?? {};

function toFinding(s: unknown): Finding {
  const f = json(s);
  return {
    fingerprint: text(f.fingerprint)!,
    tools: texts(f.tools),
    domain: text(f.domain) as Finding["domain"],
    category: text(f.category) as Finding["category"],
    ruleId: text(f.ruleId)!,
    title: text(f.title)!,
    severity: text(f.severity) as Severity,
    cwe: text(f.cwe),
    path: text(f.path)!,
    line: num(f.line),
    endLine: num(f.endLine),
    package: f.package ? { name: text(f.package.name)!, version: text(f.package.version)!, ecosystem: text(f.package.ecosystem)!, fixed: text(f.package.fixed) } : undefined,
    aliases: f.aliases && texts(f.aliases),
    // Only a real boolean: a string or object must not ride out as "known exploited".
    kev: f.kev === true || undefined,
    epss: num(f.epss),
    context: text(f.context),
  };
}

const DECISIONS = new Set<Decision["kind"]>(["accepted", "false_positive", "revoked"]);

function toDecision(s: unknown): Decision | undefined {
  const d = json(s);
  if (typeof d !== "object" || d === null) return;
  const kind = text(d.kind);
  const reason = text(d.reason);
  const by = text(d.by);
  const at = text(d.at);
  if (!kind || !DECISIONS.has(kind as Decision["kind"]) || reason === undefined || by === undefined || at === undefined) return;
  return { kind: kind as Decision["kind"], reason, by, at, expires: text(d.expires) };
}

/** Who, why and expiry. `at` is when it was recorded. Nothing else from the stored object. */
function shownDecision(d: Decision, advisories?: number) {
  return {
    kind: d.kind,
    by: d.by,
    reason: d.reason,
    ...(d.expires ? { expires: d.expires } : {}),
    at: d.at,
    ...(advisories === undefined ? {} : { advisories }),
  };
}

function toVerdict(s: unknown): Verdict {
  const v = json(s);
  return {
    verdict: text(v.verdict) as Verdict["verdict"],
    reasoning: text(v.reasoning) ?? "",
    evidence: list(v.evidence).slice(0, 20).map((e) => ({ file: text(e?.file)!, line: num(e?.line)!, quote: text(e?.quote)! })),
    unresolved_symbols: texts(v.unresolved_symbols).slice(0, 20),
    override: text(v.override),
    model: text(v.model)!,
    promptVersion: text(v.promptVersion)!,
    contextHash: text(v.contextHash)!,
    at: text(v.at)!,
  };
}

function toIntel(v: unknown): Plan["intel"] {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return;
  const i = v as Record<string, unknown>;
  const intel = { kevVersion: text(i.kevVersion) ?? "", epssModel: text(i.epssModel) ?? "", epssDate: text(i.epssDate) ?? "" };
  return intel.kevVersion || intel.epssModel || intel.epssDate ? intel : undefined;
}

function read<T>(fn: (db: DatabaseSync) => T, empty: T): T {
  const path = join(home(), "saber.db");
  if (!existsSync(path)) return empty;
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    db.exec("PRAGMA busy_timeout = 5000");
    return fn(db);
  } finally {
    db.close();
  }
}

interface Row {
  id: number;
  target: string;
  startedAt: string;
  plan: Plan;
  tools: ToolRun[];
}

const toRun = (r: Record<string, unknown>): Row => {
  const plan = json(r.plan);
  return {
    id: Number(r.id),
    target: clean(String(r.target)),
    startedAt: clean(String(r.started_at)),
    plan: { hash: text(plan.hash)!, steps: [], uncovered: texts(plan.uncovered), intel: toIntel(plan.intel) },
    tools: list(json(r.tools)).map((t) => ({
      tool: text(t.tool)!, domain: text(t.domain) as ToolRun["domain"], status: text(t.status) as ToolRun["status"],
      detail: text(t.detail), findings: num(t.findings)!, ms: num(t.ms)!,
    })),
  };
};

// Matched on the stored value, so that cleaning can never widen or narrow what is allowed.
const visible = (allowed: Allowed, r: Record<string, unknown>) => allowed === "all" || allowed.has(String(r.target));

function rows(db: DatabaseSync, allowed: Allowed): Record<string, unknown>[] {
  return db.prepare("SELECT * FROM runs ORDER BY id DESC").all().filter((r) => visible(allowed, r));
}

/** The run asked for, or the newest visible one. A hidden run looks the same as a missing one. */
function pick(db: DatabaseSync, allowed: Allowed, id?: number): { run: Row; target: string } {
  const row = id === undefined
    ? rows(db, allowed)[0]
    : db.prepare("SELECT * FROM runs WHERE id = ?").get(id);
  if (!row || !visible(allowed, row)) throw new NotFound(id === undefined ? "no scan runs are available" : `no such run: ${id}`);
  return { run: toRun(row), target: String(row.target) };
}

export class NotFound extends Error {}

const findingsOf = (db: DatabaseSync, runId: number) =>
  db.prepare("SELECT data FROM findings WHERE run_id = ? ORDER BY rowid").all(runId).map((r) => toFinding(r.data));

/** Latest verdict per fingerprint for one run. */
function verdictsOf(db: DatabaseSync, runId: number): Map<string, Verdict> {
  const out = new Map<string, Verdict>();
  for (const r of db.prepare("SELECT fingerprint, data FROM verdicts WHERE run_id = ? ORDER BY id").all(runId))
    out.set(String(r.fingerprint), toVerdict(r.data));
  return out;
}

/**
 * Latest decision per fingerprint, and only while it still applies.
 * Databases written before decisions existed have no such table, and this connection cannot create one.
 */
function activeDecisions(db: DatabaseSync, target: string): Map<string, Decision> {
  const out = new Map<string, Decision>();
  if (!db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'decisions'").get()) return out;
  const latest = new Map<string, Decision | undefined>();
  for (const r of db.prepare("SELECT fingerprint, data FROM decisions WHERE target = ? ORDER BY id").all(target))
    latest.set(String(r.fingerprint), toDecision(r.data));
  for (const [fp, d] of latest) {
    if (!isActive(d)) continue;
    out.set(fp, d);
    const cleaned = text(fp);
    if (cleaned) out.set(cleaned, d);
  }
  return out;
}

// Counted in SQL: a run can hold thousands of findings.
function counts(db: DatabaseSync, runId: number): Record<Severity, number> {
  const out = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;
  for (const r of db.prepare("SELECT json_extract(data, '$.severity') s, count(*) n FROM findings WHERE run_id = ? GROUP BY 1").all(runId))
    if (SEVERITIES.includes(r.s as Severity)) out[r.s as Severity] = Number(r.n);
  return out;
}

/** An unfinished scanner or a skipped file means the run cannot show that anything is clean. */
function coverage(run: Row) {
  return {
    // At least every case in which `saber scan` exits 4; any skipped file counts here.
    complete: !run.tools.some((t) => ["failed", "partial", "skipped"].includes(t.status)) && !run.plan.uncovered.some((u) => / file\(s\) not scanned: /.test(u)),
    tools: run.tools.map((t) => ({ tool: t.tool, status: t.status, detail: t.detail, results: t.findings })),
    notCovered: run.plan.uncovered,
  };
}

/** `intel` names the exploit data that ranked the run, when a scan had any. */
const header = (run: Row) => ({
  run: run.id,
  target: run.target,
  startedAt: run.startedAt,
  ...(run.plan.intel ? { intel: run.plan.intel } : {}),
});

export interface Page {
  limit: number;
  offset: number;
}

const page = <T>(items: T[], p: Page) => ({
  total: items.length,
  offset: p.offset,
  nextOffset: p.offset + p.limit < items.length ? p.offset + p.limit : null,
  items: items.slice(p.offset, p.offset + p.limit),
});

export function listRuns(allowed: Allowed, p: Page) {
  return read((db) => {
    const all = rows(db, allowed);
    const shown = page(all, p);
    return {
      ...shown,
      items: shown.items.map((r) => {
        const run = toRun(r);
        return { ...header(run), coverageComplete: coverage(run).complete, counts: counts(db, run.id) };
      }),
    };
  }, page([], p));
}

export function getRun(allowed: Allowed, id?: number) {
  return read<object | undefined>((db) => {
    const { run } = pick(db, allowed, id);
    return { ...header(run), counts: counts(db, run.id), coverage: coverage(run) };
  }, undefined) ?? missing();
}

export interface Filter extends Page {
  run?: number;
  minSeverity?: Severity;
  category?: string;
  verdict?: string;
  query?: string;
}

export function listFindings(allowed: Allowed, f: Filter) {
  return read<object | undefined>((db) => {
    const { run, target } = pick(db, allowed, f.run);
    const verdicts = verdictsOf(db, run.id);
    const decisions = activeDecisions(db, target);
    const q = f.query?.toLowerCase();
    const matches = findingsOf(db, run.id)
      .filter((x) => !f.minSeverity || rank(x.severity) <= rank(f.minSeverity))
      .filter((x) => !f.category || x.category === f.category)
      .filter((x) => !f.verdict || (verdicts.get(x.fingerprint)?.verdict ?? "none") === f.verdict)
      .filter((x) => !q || [x.title, x.path, x.ruleId, x.cwe, x.package?.name, x.fingerprint].some((v) => v?.toLowerCase().includes(q)))
      .sort((a, b) => Number(!!b.kev) - Number(!!a.kev) || rank(a.severity) - rank(b.severity) || (b.epss ?? 0) - (a.epss ?? 0));
    const shown = page(matches, f);
    return {
      ...header(run),
      coverageComplete: coverage(run).complete,
      notCovered: run.plan.uncovered,
      ...shown,
      items: shown.items.map((x) => {
        const decision = decisions.get(x.fingerprint);
        return { ...x, verdict: verdicts.get(x.fingerprint)?.verdict ?? "none", ...(decision ? { decision: shownDecision(decision) } : {}) };
      }),
    };
  }, undefined) ?? missing();
}

export function getFinding(allowed: Allowed, fingerprint: string, runId?: number) {
  return read<object | undefined>((db) => {
    const { run, target } = pick(db, allowed, runId);
    const row = db.prepare("SELECT fingerprint, data FROM findings WHERE run_id = ? AND fingerprint = ?").get(run.id, fingerprint);
    if (!row) throw new NotFound(`no finding ${clean(fingerprint).slice(0, 64)} in run ${run.id}`);
    const finding = toFinding(row.data);
    const decisions = activeDecisions(db, target);
    const decision = decisions.get(finding.fingerprint) ?? decisions.get(String(row.fingerprint));
    const verdicts = db.prepare("SELECT data FROM verdicts WHERE run_id = ? AND fingerprint = ? ORDER BY id DESC LIMIT 20").all(run.id, fingerprint);
    return {
      ...header(run),
      finding,
      verdicts: verdicts.map((v) => toVerdict(v.data)),
      ...(decision ? { decision: shownDecision(decision) } : {}),
    };
  }, undefined) ?? missing();
}

/** Active decisions for the advisories in each package, keyed the way the group was. */
function withDecisions(findings: Finding[], decisions: Map<string, Decision>) {
  return groupDependencies(findings).map((g) => {
    const hits = findings.filter((f) =>
      f.category === "dependency" && f.package?.name === g.name && f.package.version === g.version && f.path === g.path && decisions.has(f.fingerprint));
    if (!hits.length) return g;
    const grouped = new Map<string, { decision: Decision; advisories: number }>();
    for (const f of hits) {
      const d = decisions.get(f.fingerprint)!;
      const key = JSON.stringify([d.kind, d.by, d.reason, d.expires ?? ""]);
      const row = grouped.get(key);
      if (row) {
        row.advisories++;
        if (d.at > row.decision.at) row.decision = d;
      } else grouped.set(key, { decision: d, advisories: 1 });
    }
    return { ...g, decisions: [...grouped.values()].map(({ decision, advisories }) => shownDecision(decision, advisories)) };
  });
}

export function listDependencies(allowed: Allowed, p: Page, runId?: number) {
  return read<object | undefined>((db) => {
    const { run, target } = pick(db, allowed, runId);
    const findings = findingsOf(db, run.id);
    return { ...header(run), coverageComplete: coverage(run).complete, ...page(withDecisions(findings, activeDecisions(db, target)), p) };
  }, undefined) ?? missing();
}

function missing(): never {
  throw new NotFound("no scan results yet; run `saber scan` first");
}
