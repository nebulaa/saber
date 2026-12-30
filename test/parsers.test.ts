import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { TOOLS } from "../packages/tools/index.ts";

const EXT: Record<string, string> = { bandit: "json", "osv-scanner": "json" };

// Fixtures are trimmed real output from the pinned versions.
for (const id of ["opengrep", "bandit", "kingfisher", "osv-scanner", "checkov", "hadolint", "zizmor"]) {
  test(`${id} output parses to findings with relative paths`, () => {
    const raw = readFileSync(join(import.meta.dirname, "fixtures/outputs", `${id}.${EXT[id] ?? "sarif"}`), "utf8");
    const { findings } = TOOLS.find((t) => t.id === id)!.parse(raw, 1);
    assert.ok(findings.length);
    for (const f of findings) {
      assert.ok(f.path && !f.path.startsWith("/") && !f.path.startsWith("src/"), f.path);
      assert.ok(f.ruleId && f.title && f.severity);
    }
  });
}

test("broken output throws rather than reading as clean", () => {
  for (const t of TOOLS) assert.throws(() => t.parse("oops", 0), t.id);
});

test("hardcoded password values never reach a title", () => {
  const raw = JSON.stringify({
    errors: [],
    results: [{ test_id: "B105", issue_text: "Possible hardcoded password: 'hunter2'", issue_severity: "LOW", filename: "/src/a.py", line_number: 1 }],
  });
  const [f] = TOOLS.find((t) => t.id === "bandit")!.parse(raw, 1).findings;
  assert.equal(f.category, "secret");
  assert.doesNotMatch(f.title, /hunter2/);
});

test("a version-tag pin ranks below a branch, and assert checks are informational", () => {
  const sarif = (ruleId: string, snippet: string) => JSON.stringify({ runs: [{ results: [{
    ruleId, level: "error", message: { text: "m" },
    locations: [{ physicalLocation: { artifactLocation: { uri: "a.yml" }, region: { startLine: 1, snippet: { text: snippet } } } }],
  }] }] });
  const severity = (tool: string, raw: string) => TOOLS.find((t) => t.id === tool)!.parse(raw, 0).findings[0].severity;
  assert.equal(severity("zizmor", sarif("zizmor/unpinned-uses", "actions/checkout@v7")), "medium");
  assert.equal(severity("zizmor", sarif("zizmor/unpinned-uses", "google/x@master")), "high");
  assert.equal(severity("opengrep", sarif("rules.gitlab.python.assert.python_assert_rule-assert-used", "")), "info");
});

test("the OSV fix comes from the range that holds the installed version", () => {
  const fixedFor = (version: string, ...events: object[][]) => {
    const vuln = { id: "GHSA-1", affected: events.map((e) => ({ package: { name: "lib" }, ranges: [{ type: "ECOSYSTEM", events: e }] })) };
    const raw = JSON.stringify({ results: [{ source: { path: "/src/requirements.txt" }, packages: [{ package: { name: "lib", version, ecosystem: "PyPI" }, groups: [{ ids: ["GHSA-1"], max_severity: "9" }], vulnerabilities: [vuln] }] }] });
    return TOOLS.find((t) => t.id === "osv-scanner")!.parse(raw, 1).findings[0].package!.fixed;
  };
  const old = [{ introduced: "0" }, { fixed: "1.5" }];
  const current = [{ introduced: "2.0" }, { fixed: "2.3" }];
  assert.equal(fixedFor("2.1", old, current), "2.3");
  assert.equal(fixedFor("1.0", old, current), "1.5");
  assert.equal(fixedFor("2.1", [...old, ...current]), "2.3");
  assert.equal(fixedFor("3.1", old, [{ introduced: "3.0" }]), undefined, "no fix for this branch");
  assert.equal(fixedFor("2.5", old, current), undefined, "never a version below the installed one");
});
