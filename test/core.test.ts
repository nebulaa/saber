import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, symlinkSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { detect } from "../packages/core/detect.ts";
import { snapshot, walk } from "../packages/core/files.ts";
import { merge } from "../packages/core/findings.ts";
import { loadLock } from "../packages/core/lock.ts";
import { makePlan } from "../packages/core/plan.ts";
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
const planFor = (root: string, offline = false) => makePlan(TOOLS, detect(root, walk(root).files), loadLock(), offline);

test("the plan is the same every time for the same target", () => {
  const root = project({ "a.py": "x = 1\n", "requirements.txt": "flask==1.0\n" });
  assert.deepEqual(planFor(root), planFor(root));
  assert.notEqual(planFor(root).hash, planFor(root, true).hash);
});

test("every tool appears in the plan with a reason when it does not run", () => {
  const plan = planFor(project({ "a.py": "x = 1\n" }));
  assert.equal(plan.steps.length, TOOLS.length);
  for (const s of plan.steps) assert.ok(s.action === "run" || s.reason, s.tool);
});

test("offline skips network tools instead of dropping them", () => {
  const plan = planFor(project({ "requirements.txt": "flask==1.0\n" }), true);
  assert.equal(plan.steps.find((s) => s.tool === "osv-scanner")?.action, "skip");
});

test("unpinned dependencies are reported as not covered", () => {
  const plan = planFor(project({ "package.json": "{}" }));
  assert.match(plan.uncovered.join(), /without a lockfile/);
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
  for (const tool of TOOLS.filter((t) => t.network === "none")) {
    const step = { ...plan.steps.find((s) => s.tool === tool.id)!, image: "img", args: [] };
    const args = dockerArgs(tool, step, loadLock(), "/s", "/o", "n").join(" ");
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
  const moved = merge([{ tool: "x", domain: "code", findings: [{ ...f, line: 40 }] }], () => "query(x)");
  assert.equal(moved[0].fingerprint, one[0].fingerprint);
});
