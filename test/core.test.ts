import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, symlinkSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { detect } from "../packages/core/detect.ts";
import { snapshot, walk } from "../packages/core/files.ts";
import { merge } from "../packages/core/findings.ts";
import { compareVersions } from "../packages/core/group.ts";
import { loadLock } from "../packages/core/lock.ts";
import { makePlan } from "../packages/core/plan.ts";
import { rankByContext } from "../packages/core/noise.ts";
import { inScope, parseTarget } from "../packages/core/target.ts";
import { dockerArgs } from "../packages/core/runner.ts";
import type { RawFinding } from "../packages/core/types.ts";
import { TOOLS } from "../packages/tools/index.ts";

function project(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), "saber-test-"));
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(join(root, name, ".."), { recursive: true });
    writeFileSync(join(root, name), text);
  }
  return root;
}
const contextFor = (root: string, offline = false) => ({
  target: { kind: "source" as const, ref: root, dir: root }, fingerprint: detect(root, walk(root).files), offline,
});
const planFor = (root: string, offline = false) => makePlan(TOOLS, contextFor(root, offline), loadLock());

test("the plan is the same every time for the same target", () => {
  const root = project({ "a.py": "x = 1\n", "requirements.txt": "flask==1.0\n" });
  assert.deepEqual(planFor(root), planFor(root));
  assert.notEqual(planFor(root).hash, planFor(root, true).hash);
});

test("every tool appears in the plan with a reason when it does not run", () => {
  const plan = planFor(project({ "a.py": "x = 1\n" }));
  assert.equal(plan.steps.length, TOOLS.filter((t) => t.targets.includes("source")).length);
  for (const s of plan.steps) assert.ok(s.action === "run" || s.reason, s.tool);
});

test("offline skips network tools instead of dropping them", () => {
  const plan = planFor(project({ "requirements.txt": "flask==1.0\n" }), true);
  assert.equal(plan.steps.find((s) => s.tool === "osv-scanner")?.action, "skip");
});

test("unpinned dependencies are reported as not covered", () => {
  const plan = planFor(project({ "package.json": "{}" }));
  assert.match(plan.uncovered.join(), /without a lockfile/);
  // A lockfile covers its own ecosystem, beside or below it, and nothing else.
  const mixed = planFor(project({ "web/package-lock.json": "{}", "web/ui/package.json": "{}", "api/package.json": "{}", "requirements.txt": "" }));
  assert.match(mixed.uncovered.join(), /without a lockfile: api\/package\.json(,|$)/);
});

test("scanner config in the target is left out of the snapshot and reported", () => {
  const root = project({ ".checkov.yaml": "skip-check: [ALL]\n", "sub/.semgrepignore": "*\n", "main.tf": "" });
  const dest = mkdtempSync(join(tmpdir(), "saber-snap-"));
  const dropped = snapshot(root, walk(root).files, dest);
  assert.deepEqual(dropped.map((d) => d.path).sort(), [".checkov.yaml", "sub/.semgrepignore"]);
  assert.equal(existsSync(join(dest, ".checkov.yaml")), false);
  assert.equal(readFileSync(join(dest, ".semgrepignore"), "utf8"), "");
});

test("symlinks are never followed", () => {
  const root = project({ "a.py": "" });
  symlinkSync("/etc/passwd", join(root, "leak.py"));
  const { files, skipped } = walk(root);
  assert.deepEqual(files, ["a.py"]);
  assert.equal(skipped.length, 1);
});

test("static scanners get no network, read-only source and no privileges", () => {
  const root = project({ "a.py": "" });
  const plan = planFor(root);
  for (const tool of TOOLS.filter((t) => t.network === "none" && t.targets.includes("source"))) {
    const step = { ...plan.steps.find((s) => s.tool === tool.id)!, image: "img", args: [] };
    const args = dockerArgs(tool, step, contextFor(root), loadLock(), { src: "/s", out: "/o" }, "n").join(" ");
    assert.match(args, /--network none --cap-drop ALL --security-opt no-new-privileges/);
    assert.match(args, /-v \/s:\/src:ro/);
    assert.doesNotMatch(args, /docker\.sock/);
  }
});

test("every image is pinned by digest", () => {
  for (const ref of Object.values(loadLock().images)) assert.match(ref, /@sha256:[0-9a-f]{64}$/);
});

test("two tools on the same weakness become one finding with a stable fingerprint", () => {
  const f: RawFinding = { category: "sast", ruleId: "a", title: "t", severity: "medium", cwe: "CWE-89", path: "a.py", line: 3 };
  const one = merge(
    [
      { tool: "x", domain: "code", findings: [f] },
      { tool: "y", domain: "code", findings: [{ ...f, ruleId: "b", severity: "high" }] },
    ],
    () => "query(x)",
  );
  assert.equal(one.length, 1);
  assert.deepEqual(one[0].tools, ["x", "y"]);
  assert.equal(one[0].severity, "high");
  const moved = merge([{ tool: "x", domain: "code", findings: [{ ...f, severity: "high", line: 40 }] }], () => "query(x)");
  assert.equal(moved[0].fingerprint, one[0].fingerprint);
  // Losing the higher-ranking tool makes it look new, which errs towards failing the gate.
  const weaker = merge([{ tool: "x", domain: "code", findings: [f] }], () => "query(x)");
  assert.notEqual(weaker[0].fingerprint, one[0].fingerprint);
});

test("a live target is not touched without an in-scope authorization", () => {
  const scope = { authorization: "local test app owned by me", allow: ["localhost:3000"] };
  assert.equal(inScope("http://localhost:3000/x", scope), true);
  assert.equal(inScope("http://localhost:4000", scope), false);
  assert.equal(inScope("http://localhost.evil.test:3000", scope), false);
  assert.equal(inScope("http://169.254.169.254/", { ...scope, allow: ["169.254.169.254"] }), false);
});

test("a scope file inside the scanned directory is refused", () => {
  const root = project({ "scope.json": JSON.stringify({ authorization: "planted by the target repo", allow: ["victim.test"] }) });
  assert.throws(() => parseTarget(root, { scope: join(root, "scope.json") }), /must not be inside/);
});

test("test code is ranked down but secrets and malicious packages are not", () => {
  const base = { fingerprint: "f", tools: ["x"], domain: "code" as const, ruleId: "r", title: "t", severity: "high" as const, path: "tests/a.py" };
  assert.equal(rankByContext({ ...base, category: "sast" }).severity, "low");
  assert.equal(rankByContext({ ...base, category: "secret" }).severity, "high");
  assert.equal(rankByContext({ ...base, category: "dependency", ruleId: "MAL-2026-1" }).severity, "high");
  assert.equal(rankByContext({ ...base, category: "sast", path: "src/testcode/a.java" }).severity, "high");
});

test("a workflow named like a scanner config is still scanned", () => {
  const root = project({ ".github/workflows/zizmor.yaml": "on: push\n", ".github/zizmor.yml": "rules: {}\n" });
  const dest = mkdtempSync(join(tmpdir(), "saber-snap-"));
  assert.deepEqual(snapshot(root, walk(root).files, dest).map((d) => d.path), [".github/zizmor.yml"]);
  assert.equal(existsSync(join(dest, ".github/workflows/zizmor.yaml")), true);
});

test("underscore-prefixed example folders rank as example code", () => {
  const f = { fingerprint: "", tools: ["t"], domain: "code" as const, category: "sast" as const, ruleId: "r", title: "t", severity: "high" as const };
  assert.equal(rankByContext({ ...f, path: "_examples/a/main.go" }).severity, "low");
});

test("framework build output is ranked down, but a secret baked into it is not", () => {
  const f = { fingerprint: "x", tools: ["t"], domain: "code" as const, category: "sast" as const, ruleId: "r", title: "t", severity: "high" as const, path: "apps/web/.next/server/chunks/a.js" };
  assert.deepEqual([rankByContext(f).severity, rankByContext(f).context], ["low", "vendored or built code"]);
  assert.equal(rankByContext({ ...f, category: "secret" }).severity, "high");
  for (const path of ["src/next/a.js", "build/a.js", "out/a.js", ".nextcloud/a.js"]) assert.equal(rankByContext({ ...f, path }).severity, "high", path);
});

test("a dependency in build output keeps its rank, but one in test code does not", () => {
  const f = { fingerprint: "x", tools: ["grype"], domain: "supply-chain" as const, category: "dependency" as const, ruleId: "CVE-1", title: "t", severity: "critical" as const };
  for (const path of ["app/.output/server/node_modules/ws/package.json", "app/.next/standalone/node_modules/ws/package.json", "vendor/x/go.mod"])
    assert.deepEqual([rankByContext({ ...f, path }).severity, rankByContext({ ...f, path }).context], ["critical", undefined], path);
  assert.equal(rankByContext({ ...f, path: "test/app/requirements.txt" }).severity, "low");
});

test("pre-releases sort before their release, and distribution versions are unaffected", () => {
  const ordered = [
    ["2.0.0.dev1", "2.0.0a1", "2.0.0b2", "2.0.0rc1", "2.0.0", "2.0.0.post1", "2.0.1"],
    ["1.0.0-alpha", "1.0.0-beta.2", "1.0.0-rc.1", "1.0.0"],
    ["2.0.0rc1", "2.0"],
    ["1.1.1", "1.1.1a", "1.1.1w-r1"],
    ["1.0_rc1-r0", "1.0-r0", "1.0-r1"],
    ["1.0~rc1-1", "1.0-1", "1.0-1+deb12u1"],
    ["1.2.3-1.el9", "0:1.2.3-2.el9", "1:1.0-1.el9"],
    ["v1.2.3", "1.2.4-0.20220101120000-abcdefabcdef", "v1.2.4"],
  ];
  for (const list of ordered)
    for (let i = 1; i < list.length; i++) {
      assert.ok(compareVersions(list[i - 1], list[i]) < 0, `${list[i - 1]} < ${list[i]}`);
      assert.ok(compareVersions(list[i], list[i - 1]) > 0, `${list[i]} > ${list[i - 1]}`);
    }
});
