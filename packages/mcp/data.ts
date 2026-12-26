/**
 * What an MCP client may read. The database is opened read-only, only allowed targets
 * are visible, and every string is cleaned before it leaves.
 */
import { existsSync, realpathSync, statSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { redact } from "../agent/context.ts";
import { groupDependencies } from "../core/group.ts";
import { rank } from "../core/findings.ts";
import { home } from "../core/lock.ts";
import type { Verdict } from "../core/store.ts";
import { SEVERITIES, type Finding, type Plan, type Severity, type ToolRun } from "../core/types.ts";

/** `all`, or the exact target keys a client may see. */
export type Allowed = "all" | Set<string>;

/** Directories are stored by their real path; image:, https and other targets as typed. */
export const targetFilter = (targets: string[]): Set<string> =>
  new Set(targets.map((t) => (existsSync(t) && statSync(t).isDirectory() ? realpathSync(t) : t)));

// Control, zero-width, bidirectional and "tag" characters can hide instructions from a person reading along.
const UNSAFE = /[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\u{e0000}-\u{e007f}]/gu;
const MAX_TEXT = 2000;

function clean(s: string): string {
  const visible = s.replace(UNSAFE, "\ufffd");
  // Secrets are not stored on purpose, but a title or a model's quote could carry one.
  const safe = redact(visible.split("\n"), new Set()).join("\n");
  return safe.length > MAX_TEXT ? `${safe.slice(0, MAX_TEXT)}…` : safe;
}

const parse = <T>(s: unknown): T => JSON.parse(String(s), (_k, v) => (typeof v === "string" ? clean(v) : v)) as T;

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

const toRun = (r: Record<string, unknown>): Row => ({
  id: Number(r.id),
  target: clean(String(r.target)),
  startedAt: clean(String(r.started_at)),
  plan: parse(r.plan),
  tools: parse(r.tools),
});

// Matched on the stored value, so that cleaning can never widen or narrow what is allowed.
const visible = (allowed: Allowed, r: Record<string, unknown>) => allowed === "all" || allowed.has(String(r.target));

function rows(db: DatabaseSync, allowed: Allowed): Record<string, unknown>[] {
  return db.prepare("SELECT * FROM runs ORDER BY id DESC").all().filter((r) => visible(allowed, r));
}

/** The run asked for, or the newest visible one. A hidden run looks the same as a missing one. */
function pick(db: DatabaseSync, allowed: Allowed, id?: number): Row {
  const row = id === undefined
    ? rows(db, allowed)[0]
    : db.prepare("SELECT * FROM runs WHERE id = ?").get(id);
  if (!row || !visible(allowed, row)) throw new NotFound(id === undefined ? "no scan runs are available" : `no such run: ${id}`);
  return toRun(row);
}

export class NotFound extends Error {}

const findingsOf = (db: DatabaseSync, runId: number) =>
  db.prepare("SELECT data FROM findings WHERE run_id = ? ORDER BY rowid").all(runId).map((r) => parse<Finding>(r.data));

/** Latest verdict per fingerprint for one run. */
function verdictsOf(db: DatabaseSync, runId: number): Map<string, Verdict> {
  const out = new Map<string, Verdict>();
  for (const r of db.prepare("SELECT fingerprint, data FROM verdicts WHERE run_id = ? ORDER BY id").all(runId))
    out.set(String(r.fingerprint), parse<Verdict>(r.data));
  return out;
}

// Counted in SQL: a run can hold thousands of findings.
function counts(db: DatabaseSync, runId: number): Record<Severity, number> {
  const out = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;
  for (const r of db.prepare("SELECT json_extract(data, '$.severity') s, count(*) n FROM findings WHERE run_id = ? GROUP BY 1").all(runId))
    if (SEVERITIES.includes(r.s as Severity)) out[r.s as Severity] = Number(r.n);
  return out;
}

/** A scanner that did not finish means the run cannot show that anything is clean. */
function coverage(run: Row) {
  return {
    complete: !run.tools.some((t) => ["failed", "partial", "skipped"].includes(t.status)),
    tools: run.tools.map((t) => ({ tool: t.tool, status: t.status, detail: t.detail, results: t.findings })),
    notCovered: run.plan.uncovered,
  };
}

const header = (run: Row) => ({ run: run.id, target: run.target, startedAt: run.startedAt });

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
    const run = pick(db, allowed, id);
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
    const run = pick(db, allowed, f.run);
    const verdicts = verdictsOf(db, run.id);
    const q = f.query?.toLowerCase();
    const matches = findingsOf(db, run.id)
      .filter((x) => !f.minSeverity || rank(x.severity) <= rank(f.minSeverity))
      .filter((x) => !f.category || x.category === f.category)
      .filter((x) => !f.verdict || (verdicts.get(x.fingerprint)?.verdict ?? "none") === f.verdict)
      .filter((x) => !q || [x.title, x.path, x.ruleId, x.cwe, x.package?.name, x.fingerprint].some((v) => v?.toLowerCase().includes(q)))
      .sort((a, b) => rank(a.severity) - rank(b.severity));
    const shown = page(matches, f);
    return {
      ...header(run),
      coverageComplete: coverage(run).complete,
      ...shown,
      items: shown.items.map((x) => ({ ...x, verdict: verdicts.get(x.fingerprint)?.verdict ?? "none" })),
    };
  }, undefined) ?? missing();
}

export function getFinding(allowed: Allowed, fingerprint: string, runId?: number) {
  return read<object | undefined>((db) => {
    const run = pick(db, allowed, runId);
    const row = db.prepare("SELECT data FROM findings WHERE run_id = ? AND fingerprint = ?").get(run.id, fingerprint);
    if (!row) throw new NotFound(`no finding ${clean(fingerprint).slice(0, 64)} in run ${run.id}`);
    const verdicts = db.prepare("SELECT data FROM verdicts WHERE run_id = ? AND fingerprint = ? ORDER BY id DESC").all(run.id, fingerprint);
    return { ...header(run), finding: parse<Finding>(row.data), verdicts: verdicts.map((v) => parse<Verdict>(v.data)) };
  }, undefined) ?? missing();
}

export function listDependencies(allowed: Allowed, p: Page, runId?: number) {
  return read<object | undefined>((db) => {
    const run = pick(db, allowed, runId);
    return { ...header(run), coverageComplete: coverage(run).complete, ...page(groupDependencies(findingsOf(db, run.id)), p) };
  }, undefined) ?? missing();
}

function missing(): never {
  throw new NotFound("no scan results yet; run `saber scan` first");
}
