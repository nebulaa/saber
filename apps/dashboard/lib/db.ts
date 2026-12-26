import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { DatabaseSync, type SQLInputValue } from "node:sqlite";
import type { Run, Verdict } from "../../../packages/core/store.ts";
import { SEVERITIES, type Finding, type Severity } from "../../../packages/core/types.ts";

export const PAGE_SIZE = 50;
export const VERDICTS = ["true_positive", "false_positive", "needs_review", "none"];

export type Counts = Record<Severity, number>;
export type Row = Finding & { verdict?: string };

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
    const order = `CASE ${field("severity")} ${SEVERITIES.map((s, i) => `WHEN '${s}' THEN ${i}`).join(" ")} ELSE 9 END, f.rowid`;
    const rows = db
      .prepare(`SELECT f.data, json_extract(v.data, '$.verdict') verdict ${from} ORDER BY ${order} LIMIT ? OFFSET ?`)
      .all(...args, PAGE_SIZE, (page - 1) * PAGE_SIZE)
      .map((r) => ({ ...parse<Finding>(r.data), verdict: r.verdict ? clean(String(r.verdict)) : undefined }));
    return { rows, total, page };
  });
}

export function finding(runId: number, fingerprint: string): { finding: Finding; verdicts: Verdict[] } | undefined {
  return read(undefined, (db) => {
    const row = db.prepare("SELECT data FROM findings WHERE run_id = ? AND fingerprint = ?").get(runId, fingerprint);
    if (!row) return;
    const verdicts = db.prepare("SELECT data FROM verdicts WHERE run_id = ? AND fingerprint = ? ORDER BY id DESC").all(runId, fingerprint);
    return { finding: parse<Finding>(row.data), verdicts: verdicts.map((v) => parse<Verdict>(v.data)) };
  });
}

export function dependencies(runId: number): Finding[] {
  return read([], (db) =>
    db.prepare("SELECT data FROM findings WHERE run_id = ? AND json_extract(data, '$.category') = 'dependency' ORDER BY rowid")
      .all(runId)
      .map((r) => parse<Finding>(r.data)));
}
