import assert from "node:assert/strict";
import { join } from "node:path";
import { test } from "node:test";
import { buildContext, redact } from "../packages/agent/context.ts";
import { readEvents } from "../packages/agent/opencode.ts";
import { parseReview } from "../packages/agent/review.ts";
import { buildPrompt, checkVerdict, triageable } from "../packages/agent/triage.ts";
import { walk } from "../packages/core/files.ts";
import type { Finding } from "../packages/core/types.ts";

const root = join(import.meta.dirname, "fixtures/eval");
const finding: Finding = {
  fingerprint: "f", tools: ["opengrep"], domain: "code", category: "sast", ruleId: "sqli", title: "SQL injection",
  severity: "high", path: "app.py", line: 12, cwe: "CWE-89",
};
const context = () => buildContext(root, walk(root).files, finding, [finding]);
const reply = (o: object) => JSON.stringify({ evidence: [], unresolved_symbols: [], reasoning: "r", ...o });
const realEvidence = [{ file: "helpers.py", line: 3, quote: "return value.strip()" }];

test("context includes the body of the sanitizer, not just its name", () => {
  assert.ok(context().some((s) => s.file === "helpers.py" && s.lines.join("\n").includes("return value.strip()")));
});

test("a dismissal with real evidence stands", () => {
  assert.equal(checkVerdict(reply({ verdict: "false_positive", evidence: realEvidence }), finding, context()).verdict, "false_positive");
});

test("a dismissal is downgraded when evidence is invented, missing, or incomplete", () => {
  const cases = [
    reply({ verdict: "false_positive" }),
    reply({ verdict: "false_positive", evidence: [{ file: "helpers.py", line: 3, quote: "value.replace(quote)" }] }),
    reply({ verdict: "false_positive", evidence: [{ file: "other.py", line: 1, quote: "safe()" }] }),
    reply({ verdict: "false_positive", evidence: realEvidence, unresolved_symbols: ["db.execute"] }),
    "I think it is fine",
  ];
  for (const c of cases) assert.equal(checkVerdict(c, finding, context()).verdict, "needs_review", c);
});

test("critical findings are never dismissed automatically", () => {
  const r = checkVerdict(reply({ verdict: "false_positive", evidence: realEvidence }), { ...finding, severity: "critical" }, context());
  assert.equal(r.verdict, "needs_review");
});

test("secrets and dependency findings are not sent to the model", () => {
  for (const category of ["secret", "dependency"] as const) assert.equal(triageable({ ...finding, category }), false);
});

test("secrets are redacted from context", () => {
  const out = redact(
    ['password = "hunter2"', "key = 'AKIAABCDEFGHIJKLMNOP'", "-----BEGIN RSA PRIVATE KEY-----", "MIIEowIBAAKCAQEA", "-----END RSA PRIVATE KEY-----", "flagged"],
    new Set([6]),
  ).join("\n");
  assert.doesNotMatch(out, /hunter2|AKIAABCD|MIIEow|flagged/);
});

test("scanned text sits inside a marker it cannot predict", () => {
  const a = buildPrompt(finding, context());
  const b = buildPrompt(finding, context());
  assert.notEqual(a, b);
});

test("any tool call by the judge aborts triage", () => {
  const text = JSON.stringify({ type: "text", part: { type: "text", text: "{}" } });
  assert.equal(readEvents(text), "{}");
  assert.throws(() => readEvents(`${JSON.stringify({ type: "tool_use", part: { type: "tool" } })}\n${text}`), /tool/);
});

test("AI review keeps only reports that quote a real line", () => {
  const chunk = { path: "a.js", start: 11, lines: ["app.get('/x', handler)", "const a = 1"] };
  const reply = JSON.stringify({ findings: [
    { line: 11, quote: "app.get('/x', handler)", cwe: "CWE-862", severity: "high", title: "no auth" },
    { line: 12, quote: "eval(input)", title: "invented" },
    { line: 99, quote: "const a = 1", title: "outside" },
  ] });
  const r = parseReview(reply, chunk);
  assert.equal(r.findings.length, 1);
  assert.equal(r.rejected, 2);
});
