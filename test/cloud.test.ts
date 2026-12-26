import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { CLOUD_TOOLS } from "../packages/tools/cloud.ts";
import type { ToolContext } from "../packages/core/types.ts";

const tool = (id: string) => CLOUD_TOOLS.find((t) => t.id === id)!;
const fixture = (name: string) => readFileSync(join(import.meta.dirname, "fixtures/outputs", `${name}.json`), "utf8");
const ctx = (kind: "cloud" | "k8s", ref: string) => ({ target: { kind, ref }, offline: false }) as ToolContext;

test("prowler reports only failed checks", () => {
  const { findings, problems } = tool("prowler-aws").parse(fixture("cloud-prowler"), 3);
  assert.equal(findings.length, 3);
  assert.deepEqual(problems, []);
  for (const f of findings) assert.ok(f.category === "cloud" && f.ruleId && f.title && f.path && f.severity);
});

test("prowler errors make the run partial, and an empty result is not clean", () => {
  const doc = JSON.parse(fixture("cloud-prowler"));
  const parse = tool("prowler-aws").parse;
  assert.match(parse(JSON.stringify({ ...doc, errors: ["AccessDenied"] }), 0).problems[0], /AccessDenied/);
  assert.throws(() => parse(JSON.stringify({ errors: [], findings: [] }), 0));
  assert.throws(() => parse("[]", 0));
});

test("prowler findings in different regions stay apart", () => {
  const r = { status_code: "FAIL", severity: "High", metadata: { event_code: "x" }, finding_info: { title: "t" }, resources: [{ uid: "arn:aws:iam::1:root", region: "eu-west-1" }] };
  const [f] = tool("prowler-aws").parse(JSON.stringify({ errors: [], findings: [r] }), 3).findings;
  assert.equal(f.path, "eu-west-1/arn:aws:iam::1:root");
});

test("kubescape reports failed controls per resource", () => {
  const { findings, problems } = tool("kubescape").parse(fixture("cloud-kubescape"), 0);
  assert.ok(findings.some((f) => f.path === "/v1/default/Pod/bad" && /Pod default\/bad/.test(f.title)));
  assert.ok(findings.some((f) => f.context && f.severity === "low"));
  // Node data the CLI can never collect is declared by the plan instead.
  assert.deepEqual(problems, []);
});

test("kubescape with too few permissions is partial", () => {
  const { problems } = tool("kubescape").parse(fixture("cloud-kubescape-limited"), 0);
  assert.match(problems.join("; "), /clusterroles/);
  assert.match(problems.join("; "), /C-0002/);
});

test("unreadable cloud output throws", () => {
  for (const t of CLOUD_TOOLS) for (const raw of ["oops", "{}"]) assert.throws(() => t.parse(raw, 0), t.id);
});

test("only the chosen provider applies, and a typo is an error", () => {
  const applies = CLOUD_TOOLS.filter((t) => t.targets.includes("cloud") && !t.notApplicable(ctx("cloud", "gcp")));
  assert.deepEqual(applies.map((t) => t.id), ["prowler-gcp"]);
  assert.throws(() => tool("prowler-aws").notApplicable(ctx("cloud", "awz")), /cloud:aws/);
});

test("credentials are passed by name or read-only mount, never in arguments", () => {
  const saved = { ...process.env };
  // A fake home, so the test never looks at real credentials.
  const home = mkdtempSync(join(tmpdir(), "saber-cloud-"));
  try {
    for (const k of Object.keys(process.env)) if (/^(AWS_|AZURE_|GOOGLE_|KUBECONFIG)/.test(k)) delete process.env[k];
    process.env.HOME = home;
    process.env.AWS_SECRET_ACCESS_KEY = "not-a-real-secret";
    for (const t of CLOUD_TOOLS) assert.doesNotMatch(t.args(ctx("cloud", "aws")).join(" "), /not-a-real-secret/);
    assert.deepEqual(tool("kubescape").hostMounts!(ctx("k8s", "c")), []);
    process.env.KUBECONFIG = join(home, "kc");
    writeFileSync(process.env.KUBECONFIG, "");
    assert.deepEqual(tool("kubescape").hostMounts!(ctx("k8s", "c")), [[join(home, "kc"), "/tmp/.kube/config"]]);
  } finally {
    process.env = saved;
    rmSync(home, { recursive: true, force: true });
  }
});
