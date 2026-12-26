import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { loadLock } from "../packages/core/lock.ts";
import { makePlan } from "../packages/core/plan.ts";
import type { Scope, ToolContext } from "../packages/core/types.ts";
import { WEB_TOOLS, zapPlan } from "../packages/tools/web.ts";

const tool = (id: string) => WEB_TOOLS.find((t) => t.id === id)!;
const parse = (id: string, file: string) =>
  tool(id).parse(readFileSync(join(import.meta.dirname, "fixtures/outputs", file), "utf8"), 0);

const ctx = (scope?: Partial<Scope>, dir?: string): ToolContext => ({
  target: {
    kind: "web", ref: "http://127.0.0.1:5071", dir,
    scope: scope && { authorization: "test app on this machine", allow: ["127.0.0.1:5071"], ...scope },
  },
  fingerprint: { root: "", languages: [], manifests: [], dockerfiles: [], iac: [], workflows: [], models: [], files: 0 },
  offline: false,
});

test("noir output is checked but reports no findings", () => {
  assert.deepEqual(parse("noir", "web-noir.json"), { findings: [], problems: [] });
  assert.equal(tool("noir").parse('{"paths":{}}', 0).problems.length, 1);
});

test("zap alerts keep the attacked parameter and drop header names from URLs", () => {
  const { findings, problems } = parse("zap", "web-zap.json");
  assert.deepEqual(problems, []);
  const xss = findings.filter((f) => f.ruleId === "zap/40012");
  assert.ok(xss.some((f) => f.path === "http://127.0.0.1:5071/search?q=" && f.severity === "high" && f.cwe === "CWE-79"));
  assert.ok(findings.filter((f) => f.ruleId === "zap/10021").every((f) => !f.path.includes("?")));
});

test("zap with no site is not a clean result", () => {
  assert.equal(tool("zap").parse('{"site":[]}', 0).problems.length, 1);
});

test("nuclei matches parse, and missing or partial output is never clean", () => {
  const { findings, problems } = parse("nuclei", "web-nuclei.jsonl");
  assert.deepEqual(problems, []);
  assert.ok(findings.some((f) => f.ruleId === "nuclei/laravel-env" && f.path.endsWith("/.env") && f.cwe === "CWE-522"));
  assert.throws(() => tool("nuclei").parse("", 0));
  const late = '{"saberProblem":"nuclei ran out of time"}\n{"saberDone":true}\n';
  assert.equal(tool("nuclei").parse(late, 0).problems.length, 1);
});

test("schemathesis server errors become findings on the operation's URL", () => {
  const { findings } = parse("schemathesis", "web-schemathesis.json");
  assert.deepEqual(findings.map((f) => [f.path, f.severity]), [["http://127.0.0.1:5071/items", "medium"]]);
});

const actions = (c: ToolContext) =>
  Object.fromEntries(makePlan(WEB_TOOLS, c, loadLock()).steps.map((s) => [s.tool, s.action]));

test("nothing is sent to a target without scope, and attacks need intrusive scope", () => {
  assert.deepEqual(actions(ctx(undefined, "/x")), { noir: "run", zap: "skip", nuclei: "skip", schemathesis: "skip" });
  assert.deepEqual(actions(ctx({}, "/x")), { noir: "run", zap: "run", nuclei: "run", schemathesis: "skip" });
  assert.deepEqual(actions(ctx({ intrusive: true })), { noir: "not-applicable", zap: "run", nuclei: "run", schemathesis: "not-applicable" });
});

test("a light scan has no active scan, submits no forms and excludes attacks", () => {
  const light = JSON.stringify(zapPlan(ctx({})));
  assert.doesNotMatch(light, /activeScan|"postForm":true/);
  assert.match(JSON.stringify(zapPlan(ctx({ intrusive: true }))), /activeScan/);
  const args = tool("nuclei").args(ctx({ rateLimit: 7 }));
  assert.match(args[args.indexOf("-etags") + 1], /intrusive/);
  assert.ok(args.includes("DELETE|POST|PUT|PATCH"));
  assert.equal(args[args.indexOf("-rl") + 1], "7");
  assert.ok(tool("nuclei").args(ctx({ intrusive: true })).includes("DELETE"));
});

test("the zap context does not reach other hosts or paths", () => {
  const plan = zapPlan(ctx({})) as any;
  const within = new RegExp(`^${plan.env.contexts[0].includePaths[0]}$`);
  assert.ok(within.test("http://127.0.0.1:5071/search?q=1"));
  for (const url of ["http://127.0.0.1:50710/", "http://127.0.0.1:5071.example.test/", "http://127x0.0.1:5071/"])
    assert.ok(!within.test(url), url);
});
