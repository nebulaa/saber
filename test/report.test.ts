import assert from "node:assert/strict";
import { test } from "node:test";
import type { Decision } from "../packages/core/gate.ts";
import type { Run, Verdict } from "../packages/core/store.ts";
import type { Finding, ToolRun } from "../packages/core/types.ts";
import type { RunView } from "../packages/core/view.ts";
import { toHtml } from "../packages/export/report.ts";

const now = new Date("2026-12-26T00:00:00Z");

function finding(over: Partial<Finding> = {}): Finding {
  return {
    fingerprint: "fp1", tools: ["opengrep"], domain: "code", category: "sast", ruleId: "rule",
    title: "Example finding", severity: "high", path: "app.py", line: 10, ...over,
  };
}

function tool(over: Partial<ToolRun> = {}): ToolRun {
  return { tool: "opengrep", domain: "code", status: "ran", findings: 1, ms: 1200, ...over };
}

function run(over: Partial<Run> = {}): Run {
  return {
    id: 18,
    target: "/srv/payments",
    startedAt: "2026-12-20T09:14:00.000Z",
    plan: {
      hash: "planhash12345678",
      steps: [{ tool: "opengrep", domain: "code", action: "run", image: "ghcr.io/example/opengrep@sha256:deadbeef", args: ["--token", "ARGSECRET"] }],
      uncovered: [],
      intel: { kevVersion: "2026.12.20", epssModel: "v2025.03.14", epssDate: "2026-12-20T00:00:00Z" },
    },
    tools: [tool()],
    ...over,
  };
}

function view(over: Partial<RunView> = {}): RunView {
  return { run: run(), findings: [], verdicts: new Map(), decisions: new Map(), firstSeen: new Map(), sboms: [], ...over };
}

function decision(over: Partial<Decision> = {}): Decision {
  return { kind: "accepted", reason: "reviewed", by: "ada", at: "2026-06-01T00:00:00Z", ...over };
}

function section(html: string, id: string): string {
  const start = html.indexOf(`id="${id}"`);
  assert.ok(start >= 0, id);
  const rest = html.slice(start);
  const next = rest.indexOf("<section", 1);
  return next === -1 ? rest : rest.slice(0, next);
}

const verdict = (over: Partial<Verdict> = {}): Verdict => ({
  verdict: "false_positive", reasoning: "the sink is not reached", evidence: [], unresolved_symbols: [],
  model: "claude", promptVersion: "p1", contextHash: "abc", at: "2026-12-21T00:00:00Z", ...over,
});

test("a report is one self-contained document with a locked-down policy", () => {
  const html = toHtml(view(), now);
  assert.match(html, /^<!DOCTYPE html>/);
  assert.match(html, /<meta charset="utf-8">/);
  assert.match(html, /content="default-src 'none'; script-src 'none'; style-src 'unsafe-inline'/);
  assert.match(html, /img-src 'none'/);
  assert.match(html, /base-uri 'none'/);
  assert.equal(html.includes("<script"), false);
  assert.equal(html.includes("<iframe"), false);
  assert.equal(html.includes("<link"), false);
  assert.equal(html.includes("<img"), false);
  assert.equal(html.includes("<base"), false);
  assert.equal(html.includes("<object"), false);
  assert.doesNotMatch(html, /\shref="(?!#)/);
  assert.doesNotMatch(html, /\ssrc="/);
  const style = html.slice(html.indexOf("<style>"), html.indexOf("</style>"));
  assert.equal(style.includes("url("), false);
  assert.equal(style.includes("@import"), false);
  assert.match(html, /@page/);
  assert.match(html, /@media print/);
  assert.match(html, /This is evidence from automated scanning\. It is not a certification, not a compliance attestation, and not a penetration test\./);
});

test("hostile text is escaped, stripped and redacted, and never reaches the head", () => {
  const payload = `"><script>alert(1)</script><img src=x onerror=alert(1)>\u202ebefore\u0000after\u001b`;
  const secret = "AKIAIOSFODNN7EXAMPLE password=\"hunter2secret\" ghp_123456789012345678901234567890123456";
  const html = toHtml(view({
    run: run({ target: `https://admin:s3cretpass@example.com/EVILTARGET\n${payload}` }),
    findings: [finding({
      title: payload,
      path: `src/${secret}.py`,
      ruleId: payload,
    })],
    verdicts: new Map([["fp1", verdict({
      reasoning: `${secret}\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA7secretvalue\n-----END RSA PRIVATE KEY-----`,
      evidence: [{ file: payload, line: 1, quote: secret }],
    })]]),
    decisions: new Map([["fp1", decision({ reason: `see ${secret}`, by: payload })]]),
  }), now);
  const head = html.slice(0, html.indexOf("</head>"));
  assert.equal(head.includes("EVILTARGET"), false);
  assert.equal(head.includes("<script"), false);
  assert.equal(html.includes("<script"), false);
  assert.equal(html.includes("<img"), false);
  assert.equal(html.includes("\u202e"), false);
  assert.equal(html.includes("\u0000"), false);
  assert.equal(html.includes("\u001b"), false);
  assert.equal(html.includes("s3cretpass"), false);
  assert.equal(html.includes("hunter2secret"), false);
  assert.equal(html.includes("AKIAIOSFODNN7EXAMPLE"), false);
  assert.equal(html.includes("ghp_123456789012345678901234567890123456"), false);
  assert.equal(html.includes("secretvalue"), false);
  assert.equal(html.includes("ARGSECRET"), false);
  assert.match(html, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
  assert.match(html, /\[REDACTED\]/);
  assert.match(html, /admin:\[REDACTED\]@example.com/);
});

test("a secret finding does not carry its title, even when redaction would miss it", () => {
  const html = toHtml(view({
    findings: [finding({
      category: "secret", title: "unusual-s3cret-xyz", ruleId: "kingfisher.aws", path: "config.py", line: 4,
    })],
  }), now);
  const open = section(html, "open-findings");
  assert.equal(open.includes("unusual-s3cret-xyz"), false);
  assert.match(open, /value omitted/);
  assert.match(open, /kingfisher\.aws/);
  assert.match(open, /config\.py:4/);
  assert.doesNotMatch(open, /Model opinion, not a human decision: true/);
});

test("incomplete coverage never looks like a clean result", () => {
  const html = toHtml(view({
    run: run({
      tools: [tool({ tool: "zap", status: "failed", detail: "timed out", findings: 0 })],
      plan: { hash: "planhash12345678", steps: [], uncovered: ["pages behind a login"], intel: undefined },
    }),
  }), now);
  const summary = section(html, "summary");
  assert.equal(summary.includes('data-status="incomplete"'), true);
  assert.match(summary, /Coverage incomplete/);
  assert.match(summary, /cannot be read as a clean result/);
  assert.match(summary, /1 check failed/);
  assert.match(summary, /1 area was not covered/);
  assert.equal(html.includes("No open findings recorded"), false);
  assert.equal(html.includes('data-status="none"'), false);
  assert.doesNotMatch(html, /PASSED|COMPLIANT|All clear|no issues found/i);
  assert.match(section(html, "coverage"), /timed out/);
  assert.match(section(html, "coverage"), /pages behind a login/);
  assert.ok(html.indexOf('id="coverage"') < html.indexOf('id="open-findings"'));
});

test("an unrecognised tool status is a gap, not a pass", () => {
  const html = toHtml(view({ run: run({ tools: [tool({ status: "clean" as ToolRun["status"] })] }) }), now);
  assert.match(section(html, "summary"), /Coverage incomplete/);
  assert.match(section(html, "summary"), /unusable status/);
});

test("a covered run with no open findings is not stamped as a pass", () => {
  const html = toHtml(view(), now);
  const summary = section(html, "summary");
  assert.equal(summary.includes('data-status="none"'), true);
  assert.match(summary, /No open findings recorded/);
  assert.match(summary, /not a statement that the target is secure/);
  assert.equal(html.includes("Coverage incomplete"), false);
  assert.equal(html.includes('class="banner none"'), true);
  assert.doesNotMatch(html, /PASSED|COMPLIANT|certified/);
});

test("expired decisions are open again; active ones are not", () => {
  const html = toHtml(view({
    findings: [
      finding({ fingerprint: "fp-expired", title: "SQL injection", severity: "critical", path: "login.py" }),
      finding({ fingerprint: "fp-active", title: "Old XSS", severity: "low", path: "old.py" }),
      finding({ fingerprint: "fp-revoked", title: "Revoked item", severity: "medium", path: "rev.py" }),
    ],
    firstSeen: new Map([["fp-expired", "2026-10-01T00:00:00Z"]]),
    decisions: new Map<string, Decision>([
      ["fp-expired", decision({ expires: "2026-06-01T00:00:00Z", reason: "temporary", by: "ada" })],
      ["fp-active", decision({ expires: "2027-01-01T00:00:00Z", reason: "still accepted", by: "bea" })],
      ["fp-revoked", decision({ kind: "revoked", reason: "no longer accepted", by: "cy" })],
    ]),
  }), now);
  const open = section(html, "open-findings");
  const decisions = section(html, "decisions");
  assert.match(open, /SQL injection/);
  assert.match(open, /Revoked item/);
  assert.equal(open.includes("Old XSS"), false);
  assert.equal(open.includes("fp-active"), false);
  assert.match(open, /86 days/);
  assert.match(decisions, /fp-expired/);
  assert.match(decisions, /Expired\. Counted as open again\./);
  assert.match(decisions, /ada/);
  assert.match(decisions, /temporary/);
  assert.match(decisions, /2026-06-01/);
  assert.match(decisions, /fp-active/);
  assert.match(decisions, /Active/);
  assert.match(decisions, /bea/);
  assert.match(decisions, /still accepted/);
  assert.match(decisions, /Revoked/);
  assert.match(section(html, "summary"), /expired, so/);
  assert.match(section(html, "summary"), /open again/);
  assert.match(section(html, "summary"), /active decision/);
});

test("model opinion is labelled as opinion, with KEV and EPSS", () => {
  const html = toHtml(view({
    findings: [finding({
      title: "Deserialization", kev: true, epss: 0.942, cwe: "CWE-502", aliases: ["CVE-2021-44228"],
    })],
    verdicts: new Map([["fp1", verdict({ override: "cited line was not in the file" })]]),
  }), now);
  const open = section(html, "open-findings");
  assert.match(open, /Model opinion, not a human decision/);
  assert.match(open, /false positive/);
  assert.match(open, /Saber overrode this opinion/);
  assert.match(open, /Known exploited/);
  assert.match(open, /EPSS 94\.2%/);
  assert.match(open, /CWE-502/);
  assert.match(open, /CVE-2021-44228/);
  assert.match(open, /claude/);
});

test("dependency advisories are grouped, not repeated", () => {
  const dep = (ruleId: string, fixed: string, kev?: boolean): Finding => finding({
    fingerprint: ruleId, category: "dependency", ruleId, title: `advisory ${ruleId}`,
    severity: kev ? "high" : "medium", kev, path: "package-lock.json",
    package: { name: "left-pad", version: "1.0.0", ecosystem: "npm", fixed },
  });
  const html = toHtml(view({ findings: [dep("GHSA-a", "1.5.0"), dep("GHSA-b", "2.0.0", true)] }), now);
  const deps = section(html, "dependencies");
  const open = section(html, "open-findings");
  assert.match(deps, /left-pad/);
  assert.match(deps, /2 advisories|2<\/td>/);
  assert.match(deps, /Upgrade to 2\.0\.0 or later/);
  assert.match(deps, /Known exploited/);
  assert.match(deps, /GHSA-b/);
  assert.equal(open.includes("advisory GHSA-a"), false);
  assert.match(open, /Dependency upgrades and not repeated/);
});

test("plan, exploit-data and tool versions are on the report", () => {
  const html = toHtml(view({ sboms: [{ tool: "syft", data: "SECRET-SBOM-BODY" }] }), now);
  assert.ok(html.indexOf("planhash12345678") < html.indexOf('id="coverage"'));
  assert.ok(html.indexOf("2026.12.20") < html.indexOf('id="coverage"'));
  assert.ok(html.indexOf("v2025.03.14") < html.indexOf('id="coverage"'));
  assert.match(section(html, "versions"), /sha256:deadbeef/);
  assert.match(html, /2026-12-20 09:14:00 UTC/);
  assert.match(html, /2026-12-26 00:00:00 UTC/);
  assert.equal(html.includes("SECRET-SBOM-BODY"), false);
  assert.match(html, /syft/);
  assert.match(html, /not included/);
});

test("a long run says how many findings were omitted and still counts them", () => {
  const findings = [
    finding({ fingerprint: "first", title: "title-first", severity: "critical", path: "a.py" }),
    ...Array.from({ length: 204 }, (_, i) => finding({
      fingerprint: `f${i}`, title: i === 203 ? "title-last" : `filler-${i}`, severity: "info", path: `p${String(i).padStart(4, "0")}.py`,
    })),
  ];
  const html = toHtml(view({ findings }), now);
  const open = section(html, "open-findings");
  assert.match(section(html, "summary"), /205 open findings/);
  assert.match(html, /5 open findings omitted from this report/);
  assert.match(open, /title-first/);
  assert.equal(open.includes("title-last"), false);
  assert.match(section(html, "summary"), /sev-critical">critical<\/span> 1/);
  assert.match(section(html, "summary"), /sev-info">info<\/span> 204/);
});
