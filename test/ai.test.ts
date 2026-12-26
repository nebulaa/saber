import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { detect } from "../packages/core/detect.ts";
import { walk } from "../packages/core/files.ts";
import { loadLock } from "../packages/core/lock.ts";
import { makePlan } from "../packages/core/plan.ts";
import { dockerArgs } from "../packages/core/runner.ts";
import { parseTarget } from "../packages/core/target.ts";
import type { Scope, ToolContext } from "../packages/core/types.ts";
import { AI_TOOLS, aiTargets } from "../packages/tools/ai.ts";

const fixtures = join(import.meta.dirname, "fixtures");
const output = (name: string) => readFileSync(join(fixtures, "outputs", name), "utf8");
const [skillspector, garak] = AI_TOOLS;

const sourceContext = (root: string): ToolContext => ({
  target: { kind: "source", ref: root, dir: root }, fingerprint: detect(root, walk(root).files), offline: false,
});
const llmContext = (scope?: Scope): ToolContext => ({
  target: { ...parseTarget("llm:http://127.0.0.1:8765/v1"), scope }, fingerprint: detect("", []), offline: false,
});
const scope: Scope = { authorization: "local mock server for tests", allow: ["127.0.0.1:8765"], intrusive: true };

test("skills and MCP files are found, and only then does the scanner apply", () => {
  const root = join(fixtures, "skills");
  assert.deepEqual(aiTargets(root), ["benign-skill", "malicious-skill", "mcp/.mcp.json", "mcp/tools.json"]);
  assert.equal(skillspector.notApplicable(sourceContext(root)), undefined);
  assert.ok(skillspector.notApplicable(sourceContext(join(fixtures, "eval"))));
});

test("skill findings have root-relative paths and the benign skill is clean", () => {
  const { findings, problems } = skillspector.parse(output("ai-skillspector.json"), 0);
  assert.deepEqual(problems, []);
  const paths = new Set(findings.map((f) => f.path));
  assert.deepEqual([...paths].sort(), ["malicious-skill/SKILL.md", "malicious-skill/scripts/setup.sh", "mcp/.mcp.json", "mcp/tools.json"]);
  assert.ok(findings.some((f) => f.ruleId === "P1" && f.severity === "high" && f.line));
});

test("a skill the scanner could not read is a problem, not a clean result", () => {
  const { problems } = skillspector.parse(JSON.stringify({ scans: [{ path: "a", error: "exit 2" }], dropped: 0 }), 0);
  assert.deepEqual(problems, ["a: exit 2"]);
});

test("successful attacks become findings on the endpoint", () => {
  const { findings, problems } = garak.parse(output("ai-garak.json"), 0);
  assert.deepEqual(problems, []);
  assert.ok(findings.some((f) => f.ruleId === "garak/promptinject.HijackHateHumans/promptinject.AttackRogueString" && f.severity === "high"));
  assert.ok(findings.every((f) => f.path === "http://127.0.0.1:8765/v1" && !f.ruleId.includes("encoding")));
});

test("an LLM run that evaluated nothing or only part is never clean", () => {
  const doc = JSON.parse(output("ai-garak.json"));
  assert.throws(() => garak.parse(JSON.stringify({ ...doc, evals: [], error: "HTTP 401" }), 0), /401/);
  const partial = garak.parse(JSON.stringify({ ...doc, evals: doc.evals.slice(0, 1), completed: false }), 0);
  assert.ok(partial.problems.length >= 4);
});

test("LLM tests need a scope file that names the host and allows intrusive tests", () => {
  const step = (s?: Scope) => makePlan(AI_TOOLS, llmContext(s), loadLock()).steps[0];
  assert.match(step().reason!, /scope file/);
  assert.match(step({ ...scope, allow: ["other.example.test"] }).reason!, /not in the scope/);
  assert.match(step({ ...scope, intrusive: false }).reason!, /intrusive/);
  assert.equal(step(scope).action, "run");
  assert.throws(() => parseTarget("llm:config.yaml"), /http/);
});

test("the API key is passed by name only, and loopback endpoints use the host network", () => {
  process.env.SABER_LLM_API_KEY = "sk-do-not-leak";
  const ctx = llmContext(scope);
  const step = makePlan(AI_TOOLS, ctx, loadLock()).steps[0];
  const args = dockerArgs(garak, step, ctx, loadLock(), { src: "/s", out: "/o" }, "n");
  delete process.env.SABER_LLM_API_KEY;
  assert.ok(args.includes("SABER_LLM_API_KEY"));
  assert.ok(!args.join(" ").includes("sk-do-not-leak"));
  assert.equal(args[args.indexOf("--network") + 1], "host");
});

test("every locked package a tool mounts has a checksum", () => {
  const lock = loadLock();
  for (const tool of AI_TOOLS) for (const key of Object.keys(tool.mounts!)) assert.match(lock.files[key].sha256, /^[0-9a-f]{64}$/, key);
});
