import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { Baseline, Decision } from "./gate.ts";
import { home } from "./lock.ts";
import type { Finding, Plan, ToolRun } from "./types.ts";

export interface Verdict {
  verdict: "true_positive" | "false_positive" | "needs_review";
  reasoning: string;
  evidence: { file: string; line: number; quote: string }[];
  unresolved_symbols: string[];
  /** Why Saber overrode the model, when it did. */
  override?: string;
  model: string;
  promptVersion: string;
  contextHash: string;
  at: string;
}

export interface Run {
  id: number;
  target: string;
  startedAt: string;
  plan: Plan;
  tools: ToolRun[];
}

export interface Sbom {
  tool: string;
  /** CycloneDX JSON. */
  data: string;
}

export function openStore() {
  mkdirSync(home(), { recursive: true, mode: 0o700 });
  const db = new DatabaseSync(join(home(), "saber.db"));
  // Scans may run side by side.
  db.exec("PRAGMA busy_timeout = 10000");
  db.exec(`
    CREATE TABLE IF NOT EXISTS runs (id INTEGER PRIMARY KEY, target TEXT, started_at TEXT, plan TEXT, tools TEXT);
    CREATE TABLE IF NOT EXISTS findings (run_id INTEGER, fingerprint TEXT, data TEXT, PRIMARY KEY (run_id, fingerprint));
    CREATE TABLE IF NOT EXISTS verdicts (id INTEGER PRIMARY KEY, run_id INTEGER, target TEXT, fingerprint TEXT, data TEXT);
    CREATE TABLE IF NOT EXISTS sboms (run_id INTEGER, tool TEXT, data TEXT, PRIMARY KEY (run_id, tool));
    CREATE TABLE IF NOT EXISTS decisions (id INTEGER PRIMARY KEY, target TEXT, fingerprint TEXT, data TEXT);
    CREATE TABLE IF NOT EXISTS baselines (target TEXT PRIMARY KEY, data TEXT);
  `);
  return {
    saveRun(target: string, startedAt: string, plan: Plan, tools: ToolRun[], findings: Finding[], sboms: Sbom[] = []): number {
      db.exec("BEGIN");
      const { lastInsertRowid } = db
        .prepare("INSERT INTO runs (target, started_at, plan, tools) VALUES (?, ?, ?, ?)")
        .run(target, startedAt, JSON.stringify(plan), JSON.stringify(tools));
      const insert = db.prepare("INSERT INTO findings VALUES (?, ?, ?)");
      for (const f of findings) insert.run(lastInsertRowid, f.fingerprint, JSON.stringify(f));
      for (const s of sboms) db.prepare("INSERT INTO sboms VALUES (?, ?, ?)").run(lastInsertRowid, s.tool, s.data);
      db.exec("COMMIT");
      return Number(lastInsertRowid);
    },
    run(id?: number): Run | undefined {
      const row = (id ? db.prepare("SELECT * FROM runs WHERE id = ?").get(id) : db.prepare("SELECT * FROM runs ORDER BY id DESC LIMIT 1").get()) as
        | Record<string, string | number>
        | undefined;
      return row && {
        id: Number(row.id), target: String(row.target), startedAt: String(row.started_at),
        plan: JSON.parse(String(row.plan)), tools: JSON.parse(String(row.tools)),
      };
    },
    sboms(runId: number): Sbom[] {
      return db.prepare("SELECT tool, data FROM sboms WHERE run_id = ? ORDER BY tool").all(runId).map((r) => ({ tool: String(r.tool), data: String(r.data) }));
    },
    /** Appended, never overwritten: who decided what, and when, is the audit trail. */
    saveDecision(target: string, fingerprint: string, d: Decision): void {
      db.prepare("INSERT INTO decisions (target, fingerprint, data) VALUES (?, ?, ?)").run(target, fingerprint, JSON.stringify(d));
    },
    decisions(target: string): Map<string, Decision> {
      const rows = db.prepare("SELECT fingerprint, data FROM decisions WHERE target = ? ORDER BY id").all(target);
      return new Map(rows.map((r) => [String(r.fingerprint), JSON.parse(String(r.data))]));
    },
    saveBaseline(target: string, b: Baseline): void {
      db.prepare("INSERT OR REPLACE INTO baselines VALUES (?, ?)").run(target, JSON.stringify(b));
    },
    baseline(target: string): Baseline | undefined {
      const row = db.prepare("SELECT data FROM baselines WHERE target = ?").get(target);
      return row && JSON.parse(String(row.data));
    },
    /** For each fingerprint of this target, the start of the first run that reported it. */
    firstSeen(target: string, upTo: number): Map<string, string> {
      const rows = db.prepare("SELECT f.fingerprint, min(r.started_at) at FROM findings f JOIN runs r ON r.id = f.run_id WHERE r.target = ? AND r.id <= ? GROUP BY 1").all(target, upTo);
      return new Map(rows.map((r) => [String(r.fingerprint), String(r.at)]));
    },
    /** Adds findings made after the scan, such as AI review, without touching scanner results. */
    addFindings(runId: number, findings: Finding[]): number {
      const insert = db.prepare("INSERT OR IGNORE INTO findings VALUES (?, ?, ?)");
      return findings.reduce((n, f) => n + Number(insert.run(runId, f.fingerprint, JSON.stringify(f)).changes), 0);
    },
    findings(runId: number): Finding[] {
      return db.prepare("SELECT data FROM findings WHERE run_id = ? ORDER BY rowid").all(runId).map((r) => JSON.parse(String(r.data)));
    },
    /** Verdicts are appended, never overwritten, so earlier decisions stay auditable. */
    saveVerdict(runId: number, target: string, fingerprint: string, v: Verdict): void {
      db.prepare("INSERT INTO verdicts (run_id, target, fingerprint, data) VALUES (?, ?, ?, ?)").run(runId, target, fingerprint, JSON.stringify(v));
    },
    /** A verdict confirmed against this run's code. Only these are shown. */
    verdict(runId: number, fingerprint: string): Verdict | undefined {
      const row = db.prepare("SELECT data FROM verdicts WHERE run_id = ? AND fingerprint = ? ORDER BY id DESC LIMIT 1").get(runId, fingerprint);
      return row && JSON.parse(String(row.data));
    },
    /** Latest verdict from any run; only reusable if the code it saw is unchanged. */
    cachedVerdict(target: string, fingerprint: string): Verdict | undefined {
      const row = db.prepare("SELECT data FROM verdicts WHERE target = ? AND fingerprint = ? ORDER BY id DESC LIMIT 1").get(target, fingerprint);
      return row && JSON.parse(String(row.data));
    },
  };
}
