import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { detect } from "../packages/core/detect.ts";
import { walk } from "../packages/core/files.ts";
import { loadLock } from "../packages/core/lock.ts";
import { makePlan } from "../packages/core/plan.ts";
import { IMAGE_TOOLS } from "../packages/tools/image.ts";

const tool = (id: string) => IMAGE_TOOLS.find((t) => t.id === id)!;
// Trimmed real output from the pinned versions.
const output = (name: string) => readFileSync(join(import.meta.dirname, "fixtures/outputs", name), "utf8");

test("grype matches become dependency findings that can be grouped", () => {
  const { findings, problems } = tool("grype").parse(output("image-grype.json"), 0);
  assert.equal(findings.length, 2);
  for (const f of findings) {
    assert.equal(f.category, "dependency");
    assert.ok(f.package?.name && f.package.version && f.ruleId.startsWith("CVE-"));
    assert.equal(f.path, "lib/apk/db/installed");
  }
  assert.match(problems.join(), /end-of-life/);
});

test("image secrets are located by the file inside the layer", () => {
  const [f] = tool("kingfisher-image").parse(output("image-kingfisher.sarif"), 200).findings;
  assert.equal(f.path, "app/config.py");
  assert.equal(f.category, "secret");
  assert.match(f.title, /github-pat \(layer [0-9a-f]{12}\)/);
});

test("a malicious pickle is reported and licence notes are not", () => {
  const { findings, problems } = tool("modelaudit").parse(output("image-modelaudit.json"), 1);
  assert.ok(findings.length);
  for (const f of findings) assert.deepEqual([f.path, f.severity, f.category], ["unsafe/model.pkl", "critical", "model"]);
  assert.deepEqual(problems, []);
  assert.ok(tool("modelaudit").parse(output("image-modelaudit.json"), 2).problems.length);
});

test("output that is not from the tool never reads as clean", () => {
  for (const t of IMAGE_TOOLS) assert.throws(() => t.parse("oops", 0), t.id);
});

test("model files are detected and passed to ModelAudit, only when present", () => {
  const root = join(import.meta.dirname, "fixtures/models");
  const fingerprint = detect(root, walk(root).files);
  const ctx = { target: { kind: "source" as const, ref: root, dir: root }, fingerprint, offline: true };
  const step = makePlan(IMAGE_TOOLS, ctx, loadLock()).steps.find((s) => s.tool === "modelaudit")!;
  assert.equal(step.action, "run");
  assert.ok(step.args!.includes("/src/unsafe/model.pkl"));
  assert.ok(tool("modelaudit").notApplicable({ ...ctx, fingerprint: { ...fingerprint, models: [] } }));
});

test("the tool that reads the image has no network and cannot write the database", () => {
  for (const t of IMAGE_TOOLS.filter((t) => t.id !== "grype-db")) assert.equal(t.network, "none", t.id);
  assert.equal(tool("grype").cache?.write, undefined);
});
