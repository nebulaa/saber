import assert from "node:assert/strict";
import { test } from "node:test";
import { toFailing } from "../packages/export/failing.ts";
import type { Finding, ToolRun } from "../packages/core/types.ts";

const finding = (over: Partial<Finding>): Finding => ({
  fingerprint: "a", tools: ["opengrep"], domain: "code", category: "sast", ruleId: "r", title: "t", severity: "high", path: "a.py", line: 1, ...over,
});

test("the failing view lists only what fails, counts the rest and keeps coverage", () => {
  const fails = finding({ category: "dependency", ruleId: "CVE-1", package: { name: "lib", version: "1.0", ecosystem: "PyPI", fixed: "1.1" } });
  const second = finding({ ...fails, fingerprint: "c", severity: "critical", ruleId: "MAL-2", package: { name: "lib", version: "1.0", ecosystem: "PyPI" } });
  const code = finding({ fingerprint: "d" });
  const rest = finding({ fingerprint: "b", severity: "medium" });
  const tools: ToolRun[] = [
    { tool: "opengrep", domain: "code", status: "ran", findings: 1, ms: 1 },
    { tool: "bandit", domain: "code", status: "failed", detail: "timed out", findings: 0, ms: 1 },
  ];
  const out = JSON.parse(toFailing(7, [fails, second, code, rest], [fails, second, code], tools, ["not this"]));
  assert.equal(out.run, 7);
  assert.deepEqual(out.failing, [
    { fingerprint: "d", severity: "high", path: "a.py", line: 1, rule: "r", title: "t" },
    { severity: "critical", package: "lib@1.0", path: "a.py", fixed: "1.1", unfixed: 1, malicious: true, fingerprints: ["a", "c"] },
  ]);
  assert.deepEqual(out.other, { critical: 0, high: 0, medium: 1, low: 0, info: 0 });
  assert.deepEqual(out.tools[1], { tool: "bandit", status: "failed", detail: "timed out" });
  assert.deepEqual(out.uncovered, ["not this"]);
  assert.deepEqual(JSON.parse(toFailing(7, [rest], [], tools, [])).failing, []);
});
