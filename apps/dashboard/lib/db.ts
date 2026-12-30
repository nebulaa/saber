import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { DatabaseSync, type SQLInputValue } from "node:sqlite";
import { isActive, type Decision } from "../../../packages/core/gate.ts";
import { groupDependencies, type PackageGroup } from "../../../packages/core/group.ts";
import type { Run, Verdict } from "../../../packages/core/store.ts";
import { SEVERITIES, type Finding, type Severity } from "../../../packages/core/types.ts";

export const PAGE_SIZE = 50;
export const VERDICTS = ["true_positive", "false_positive", "needs_review", "none"];

export type Counts = Record<Severity, number>;
export type Row = Finding & { verdict?: string; decision?: Decision };

export type Assessed = Row & { /** Not reported by any earlier run of this target. */ isNew: boolean };

export interface DependencyRow extends PackageGroup {
  /** Unique active decisions on advisories in this package. */
  decisions: Decision[];
  /** Advisories in the group that have an active decision. */
  decided: number;
}

// Control and bidirectional-override characters could disguise what a finding says.
const UNSAFE = /[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g;
const clean = (s: string) => s.replace(UNSAFE, "\ufffd");
const parse = <T>(s: unknown): T => JSON.parse(String(s), (_k, v) => (typeof v === "string" ? clean(v) : v)) as T;

function read<T>(empty: T, fn: (db: DatabaseSync) => T): T {
  const path = join(process.env.SABER_HOME ?? join(homedir(), ".local/share/saber"), "saber.db");
  if (!existsSync(path)) return empty;
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    db.exec("PRAGMA busy_timeout = 5000");
    return fn(db);
  } finally {
    db.close();
  }
}

const toRun = (r: Record<string, unknown>): Run => ({
  id: Number(r.id),
  target: clean(String(r.target)),
  startedAt: clean(String(r.started_at)),
  plan: parse(r.plan),
  tools: parse(r.tools),
});

export const zero = () => Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Counts;

function asDecision(s: unknown): Decision | undefined {
  const d = parse<Partial<Decision>>(s);
  if (!d || typeof d !== "object") return;
  if (d.kind !== "accepted" && d.kind !== "false_positive" && d.kind !== "revoked") return;
  if (typeof d.reason !== "string" || typeof d.by !== "string" || typeof d.at !== "string") return;
  if (d.expires !== undefined && typeof d.expires !== "string") return;
  return { kind: d.kind, reason: d.reason, by: d.by, at: d.at, expires: d.expires };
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
    latest.set(String(r.fingerprint), asDecision(r.data));
  for (const [fp, d] of latest) if (isActive(d)) out.set(clean(fp), d);
  return out;
}

const targetOf = (db: DatabaseSync, runId: number) => {
  const row = db.prepare("SELECT target FROM runs WHERE id = ?").get(runId);
  return row ? String(row.target) : "";
};

export function runs(): (Run & { counts: Counts })[] {
  return read([], (db) => {
    const counts = new Map<number, Counts>();
    for (const r of db.prepare("SELECT run_id, json_extract(data, '$.severity') s, count(*) n FROM findings GROUP BY 1, 2").all()) {
      const c = counts.get(Number(r.run_id)) ?? zero();
      c[String(r.s) as Severity] = Number(r.n);
      counts.set(Number(r.run_id), c);
    }
    return db.prepare("SELECT * FROM runs ORDER BY id DESC").all().map((r) => ({ ...toRun(r), counts: counts.get(Number(r.id)) ?? zero() }));
  });
}

export function run(id: string): Run | undefined {
  if (!/^\d{1,15}$/.test(id)) return;
  return read(undefined, (db) => {
    const row = db.prepare("SELECT * FROM runs WHERE id = ?").get(Number(id));
    return row && toRun(row);
  });
}

/** Latest run of the first of these targets that has one. */
export function latestRun(targets: string[]): Run | undefined {
  return read(undefined, (db) => {
    const latest = db.prepare("SELECT * FROM runs WHERE target = ? ORDER BY id DESC LIMIT 1");
    for (const t of targets) {
      const row = latest.get(t);
      if (row) return toRun(row);
    }
  });
}

/** A whole run with what people, the model and earlier runs say about each finding. */
export function assessed(runId: number): Assessed[] {
  return read([], (db) => {
    const target = targetOf(db, runId);
    const decisions = activeDecisions(db, target);
    const verdicts = new Map(db.prepare("SELECT fingerprint, json_extract(data, '$.verdict') v, max(id) FROM verdicts WHERE run_id = ? GROUP BY fingerprint").all(runId).map((r) => [clean(String(r.fingerprint)), clean(String(r.v))]));
    const earlier = new Set(db.prepare("SELECT DISTINCT f.fingerprint FROM findings f JOIN runs r ON r.id = f.run_id WHERE r.target = ? AND r.id < ?").all(target, runId).map((r) => clean(String(r.fingerprint))));
    return db.prepare("SELECT data FROM findings WHERE run_id = ? ORDER BY rowid").all(runId).map((r) => {
      const f = parse<Finding>(r.data);
      return { ...f, verdict: verdicts.get(f.fingerprint), decision: decisions.get(f.fingerprint), isNew: earlier.size > 0 && !earlier.has(f.fingerprint) };
    });
  });
}

export function summary(runId: number) {
  return read([], (db) =>
    db.prepare("SELECT json_extract(data, '$.domain') domain, json_extract(data, '$.severity') severity, count(*) n FROM findings WHERE run_id = ? GROUP BY 1, 2")
      .all(runId)
      .map((r) => ({ domain: clean(String(r.domain)), severity: String(r.severity) as Severity, n: Number(r.n) })));
}

export function categories(runId: number): string[] {
  return read([], (db) =>
    db.prepare("SELECT DISTINCT json_extract(data, '$.category') c FROM findings WHERE run_id = ? ORDER BY 1").all(runId).map((r) => clean(String(r.c))));
}

export interface Filter {
  severity: string;
  category: string;
  verdict: string;
  q: string;
  page: number;
}

export function findings(runId: number, f: Filter): { rows: Row[]; total: number; page: number } {
  return read({ rows: [], total: 0, page: 1 }, (db) => {
    const where = ["f.run_id = ?"];
    const args: SQLInputValue[] = [runId];
    const field = (name: string) => `json_extract(f.data, '$.${name}')`;
    for (const key of ["severity", "category"] as const)
      if (f[key]) {
        where.push(`${field(key)} = ?`);
        args.push(f[key]);
      }
    if (f.verdict === "none") where.push("v.data IS NULL");
    else if (f.verdict) {
      where.push("json_extract(v.data, '$.verdict') = ?");
      args.push(f.verdict);
    }
    if (f.q) {
      const like = `%${f.q.replace(/[\\%_]/g, "\\$&")}%`;
      const columns = ["title", "path", "ruleId", "cwe", "package.name", "fingerprint"];
      where.push(`(${columns.map((c) => `${field(c)} LIKE ? ESCAPE '\\'`).join(" OR ")})`);
      args.push(...columns.map(() => like));
    }
    // With max(id), SQLite takes `data` from that same row: the latest verdict.
    const from = `FROM findings f LEFT JOIN (SELECT fingerprint, data, max(id) FROM verdicts WHERE run_id = ? GROUP BY fingerprint) v
      ON v.fingerprint = f.fingerprint WHERE ${where.join(" AND ")}`;
    args.unshift(runId);
    const total = Number(db.prepare(`SELECT count(*) n ${from}`).get(...args)!.n);
    const page = Math.min(f.page, Math.max(1, Math.ceil(total / PAGE_SIZE)));
    // Known-exploited first, then severity, then EPSS — the same order a scan stores.
    const order = [
      `CASE WHEN json_type(f.data, '$.kev') = 'true' THEN 0 ELSE 1 END`,
      `CASE ${field("severity")} ${SEVERITIES.map((s, i) => `WHEN '${s}' THEN ${i}`).join(" ")} ELSE 9 END`,
      `COALESCE(${field("epss")}, 0) DESC`,
      "f.rowid",
    ].join(", ");
    const decisions = activeDecisions(db, targetOf(db, runId));
    const rows = db
      .prepare(`SELECT f.data, json_extract(v.data, '$.verdict') verdict ${from} ORDER BY ${order} LIMIT ? OFFSET ?`)
      .all(...args, PAGE_SIZE, (page - 1) * PAGE_SIZE)
      .map((r) => {
        const finding = parse<Finding>(r.data);
        const decision = decisions.get(finding.fingerprint);
        return { ...finding, verdict: r.verdict ? clean(String(r.verdict)) : undefined, ...(decision ? { decision } : {}) };
      });
    return { rows, total, page };
  });
}

export function finding(runId: number, fingerprint: string): { finding: Finding; verdicts: Verdict[]; decision?: Decision } | undefined {
  return read(undefined, (db) => {
    const row = db.prepare("SELECT data FROM findings WHERE run_id = ? AND fingerprint = ?").get(runId, fingerprint);
    if (!row) return;
    const verdicts = db.prepare("SELECT data FROM verdicts WHERE run_id = ? AND fingerprint = ? ORDER BY id DESC").all(runId, fingerprint);
    const found = parse<Finding>(row.data);
    const decision = activeDecisions(db, targetOf(db, runId)).get(found.fingerprint);
    return { finding: found, verdicts: verdicts.map((v) => parse<Verdict>(v.data)), ...(decision ? { decision } : {}) };
  });
}

function uniqueDecisions(items: Decision[]): Decision[] {
  const seen = new Set<string>();
  const out: Decision[] = [];
  for (const d of items) {
    const key = `${d.kind}\0${d.by}\0${d.reason}\0${d.expires ?? ""}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(d);
  }
  return out;
}

export function dependencies(runId: number): DependencyRow[] {
  return read([], (db) => {
    const findings = db
      .prepare("SELECT data FROM findings WHERE run_id = ? AND json_extract(data, '$.category') = 'dependency' ORDER BY rowid")
      .all(runId)
      .map((r) => parse<Finding>(r.data));
    const decisions = activeDecisions(db, targetOf(db, runId));
    return groupDependencies(findings).map((g) => {
      const matched = findings.filter((f) => f.package?.name === g.name && f.package.version === g.version && f.path === g.path && decisions.has(f.fingerprint));
      return { ...g, decisions: uniqueDecisions(matched.map((f) => decisions.get(f.fingerprint)!)), decided: matched.length };
    });
  });
}
