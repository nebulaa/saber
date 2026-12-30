import assert from "node:assert/strict";
import { test } from "node:test";
import { toFailing } from "../packages/export/failing.ts";
import { gate, type Decision } from "../packages/core/gate.ts";
import type { Finding, ToolRun } from "../packages/core/types.ts";

const finding = (over: Partial<Finding>): Finding => ({
  fingerprint: "a", tools: ["opengrep"], domain: "code", category: "sast", ruleId: "r", title: "t", severity: "high", path: "a.py", line: 1, ...over,
});
const dependency = (fingerprint: string, ruleId: string, version: string, fixed?: string, over: Partial<Finding> = {}) =>
  finding({ fingerprint, ruleId, category: "dependency", package: { name: "lib", version, ecosystem: "PyPI", fixed }, ...over });
const tools: ToolRun[] = [
  { tool: "opengrep", domain: "code", status: "ran", findings: 1, ms: 1 },
  { tool: "bandit", domain: "code", status: "failed", detail: "timed out", findings: 0, ms: 1 },
];
const view = (findings: Finding[], decisions = new Map<string, Decision>(), baseline?: Set<string>) =>
  JSON.parse(toFailing(7, findings, gate(findings, { failOn: "high", decisions, baseline }), decisions, tools, ["not this"]));

test("the failing view lists only what fails, counts the rest and keeps coverage", () => {
  const out = view([
    finding({ fingerprint: "d" }),
    dependency("a", "CVE-1", "1.0", "1.1"),
    dependency("c", "MAL-2", "1.0", undefined, { severity: "low" }),
    dependency("e", "CVE-3", "2.0", "2.1", { severity: "medium", kev: true }),
    finding({ fingerprint: "b", severity: "medium" }),
  ]);
  assert.equal(out.run, 7);
  assert.deepEqual(out.failing, [
    { severity: "high", package: "lib@1.0", path: "a.py", fixed: "1.1", unfixed: 1, malicious: true, advisories: ["CVE-1", "MAL-2"], fingerprints: ["a", "c"] },
    { severity: "medium", package: "lib@2.0", path: "a.py", fixed: "2.1", kev: true, advisories: ["CVE-3"], fingerprints: ["e"] },
    { fingerprint: "d", severity: "high", path: "a.py", line: 1, rule: "r", title: "t" },
  ]);
  assert.deepEqual(out.other, { critical: 0, high: 0, medium: 1, low: 0, info: 0 });
  assert.deepEqual(out.excused, {});
  assert.deepEqual(out.tools[1], { tool: "bandit", status: "failed", detail: "timed out" });
  assert.deepEqual(out.uncovered, ["not this"]);
});

test("accepted and baselined findings are counted apart from minor ones", () => {
  const accepted: Decision = { kind: "accepted", reason: "r", by: "b", at: "2026-01-01T00:00:00Z" };
  const out = view([finding({ severity: "critical" }), finding({ fingerprint: "b" })], new Map([["a", accepted]]), new Set(["b"]));
  assert.deepEqual(out.failing, []);
  assert.equal(out.other.critical + out.other.high, 0);
  assert.equal(out.excused.accepted.critical, 1);
  assert.equal(out.excused.baselined.high, 1);
});
