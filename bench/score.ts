/** Scoring only. No corpus-specific detection logic belongs here or in rules/. */
import type { Finding } from "../packages/core/types.ts";

const FAMILY: Record<string, string[]> = {
  pathtraver: ["CWE-22", "CWE-23", "CWE-73"],
  cmdi: ["CWE-77", "CWE-78", "CWE-88"],
  xss: ["CWE-79", "CWE-80"],
  sqli: ["CWE-89", "CWE-564"],
  ldapi: ["CWE-90"],
  codeinj: ["CWE-94", "CWE-95"],
  crypto: ["CWE-327", "CWE-326"],
  hash: ["CWE-328", "CWE-327", "CWE-916"],
  weakrand: ["CWE-330", "CWE-338"],
  trustbound: ["CWE-501"],
  deserialization: ["CWE-502"],
  redirect: ["CWE-601"],
  securecookie: ["CWE-614"],
  xxe: ["CWE-611"],
  xpathi: ["CWE-643"],
};

export interface Counts { tp: number; fp: number; fn: number; tn: number }
export interface Case { id: number; category: string; real: boolean; cwe: string }

export function parseAnswers(csv: string): Case[] {
  return csv.split("\n").flatMap((line) => {
    const m = /^BenchmarkTest(\d+),\s*(\w+),\s*(true|false),\s*(\d+)/.exec(line);
    return m ? [{ id: Number(m[1]), category: m[2], real: m[3] === "true", cwe: `CWE-${m[4]}` }] : [];
  });
}

export const matches = (f: Finding, c: Case) => (FAMILY[c.category] ?? [c.cwe]).includes(f.cwe ?? "") || f.cwe === c.cwe;

export const testId = (path: string) => Number(/BenchmarkTest(\d+)\./.exec(path)?.[1]);

/** OWASP Benchmark score: true-positive rate minus false-positive rate, averaged over categories. */
export function scoreOwasp(cases: Case[], findings: Finding[]) {
  const flagged = new Map<number, Finding[]>();
  for (const f of findings) {
    const id = testId(f.path);
    if (id) flagged.set(id, [...(flagged.get(id) ?? []), f]);
  }
  const categories: Record<string, Counts> = {};
  for (const c of cases) {
    const n = (categories[c.category] ??= { tp: 0, fp: 0, fn: 0, tn: 0 });
    const hit = (flagged.get(c.id) ?? []).some((f) => matches(f, c));
    if (c.real) hit ? n.tp++ : n.fn++;
    else hit ? n.fp++ : n.tn++;
  }
  return { categories, ...summarise(categories) };
}

export function summarise(categories: Record<string, Counts>) {
  const all = Object.values(categories);
  const rate = (a: number, b: number) => (a + b ? a / (a + b) : 0);
  const sum = (k: keyof Counts) => all.reduce((n, c) => n + c[k], 0);
  return {
    recall: rate(sum("tp"), sum("fn")),
    falsePositiveRate: rate(sum("fp"), sum("tn")),
    precision: rate(sum("tp"), sum("fp")),
    score: all.reduce((n, c) => n + rate(c.tp, c.fn) - rate(c.fp, c.tn), 0) / (all.length || 1),
  };
}

export interface Known { path: string; line: number; name: string }

/**
 * Recall against known vulnerable lines. A finding counts when it is in the file
 * within two lines; scanners often anchor a few lines away from the marker.
 */
export function scoreLines(known: Known[], findings: Finding[]) {
  const code = findings.filter((f) => f.category === "sast" || f.category === "secret");
  const missed = known.filter((k) => !code.some((f) => f.path === k.path && f.line !== undefined && k.line >= f.line - 2 && k.line <= (f.endLine ?? f.line) + 2));
  return { known: known.length, found: known.length - missed.length, recall: 1 - missed.length / (known.length || 1), reported: code.length, missed };
}
