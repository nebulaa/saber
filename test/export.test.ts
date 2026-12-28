import assert from "node:assert/strict";
import { test } from "node:test";
import type { Decision } from "../packages/core/gate.ts";
import type { Verdict } from "../packages/core/store.ts";
import type { Finding, Plan, ToolRun } from "../packages/core/types.ts";
import type { RunView } from "../packages/core/view.ts";
import { toSarif } from "../packages/export/sarif.ts";
import { toSbom } from "../packages/export/sbom.ts";
import { toVex } from "../packages/export/vex.ts";

const now = new Date("2026-12-26T00:00:00.000Z");
const controls = /[\u0000-\u001F\u007F-\u009F]/;

const finding = (over: Partial<Finding> = {}): Finding => ({
  fingerprint: "fp", tools: ["opengrep"], domain: "code", category: "sast", ruleId: "java/sqli",
  title: "SQL injection", severity: "high", path: "src/App.java", line: 12, ...over,
});

const view = (over: Partial<RunView> = {}): RunView => ({
  run: {
    id: 1,
    target: "/work/app",
    startedAt: now.toISOString(),
    plan: { hash: "plan", steps: [], uncovered: [] },
    tools: [{ tool: "opengrep", domain: "code", status: "ran", findings: 1, ms: 4 }],
  },
  findings: [],
  verdicts: new Map(),
  decisions: new Map(),
  firstSeen: new Map(),
  sboms: [],
  ...over,
});

const decision = (over: Partial<Decision> = {}): Decision => ({
  kind: "accepted", reason: "not reachable", by: "ada", at: now.toISOString(), ...over,
});

const verdict = (over: Partial<Verdict> = {}): Verdict => ({
  verdict: "false_positive", reasoning: "the sink is a constant", evidence: [], unresolved_symbols: [],
  model: "test", promptVersion: "1", contextHash: "h", at: now.toISOString(), ...over,
});

function strings(value: unknown, out: string[] = []): string[] {
  if (typeof value === "string") out.push(value);
  else if (Array.isArray(value)) for (const item of value) strings(item, out);
  else if (value && typeof value === "object") for (const item of Object.values(value)) strings(item, out);
  return out;
}

function sarif(v: RunView = view()) {
  return toSarif(v, now) as {
    version: string;
    runs: {
      tool: { driver: { name: string; rules: { id: string; defaultConfiguration: { level: string }; properties: { "security-severity": string; tags: string[] } }[] } };
      invocations: { executionSuccessful: boolean; toolExecutionNotifications?: { level: string; message: { text: string } }[] }[];
      results: {
        ruleId: string;
        level: string;
        message: { text: string };
        locations: { physicalLocation: { artifactLocation: { uri: string }; region: { startLine: number; startColumn?: number; endLine?: number } } }[];
        partialFingerprints: Record<string, string>;
        suppressions?: { kind: string; status: string; justification?: string; properties?: Record<string, string> }[];
        properties: Record<string, unknown>;
      }[];
    }[];
  };
}

test("SARIF is 2.1.0 with rules, levels, security-severity and a stable fingerprint", () => {
  const doc = sarif(view({
    findings: [finding({ cwe: "CWE-89", severity: "critical", title: "SQL injection" }), finding({ fingerprint: "other", severity: "low", line: 40 })],
  }));
  assert.equal(doc.version, "2.1.0");
  assert.equal(doc.runs[0].tool.driver.name, "Saber");
  const rule = doc.runs[0].tool.driver.rules[0];
  assert.equal(rule.id, "java/sqli");
  assert.equal(rule.defaultConfiguration.level, "error");
  assert.equal(rule.properties["security-severity"], "9.0");
  assert.ok(rule.properties.tags.includes("external/cwe/cwe-89"));
  const [first, second] = doc.runs[0].results;
  assert.equal(first.level, "error");
  assert.equal(second.level, "note");
  assert.equal(first.locations[0].physicalLocation.artifactLocation.uri, "src/App.java");
  assert.equal(first.locations[0].physicalLocation.region.startLine, 12);
  assert.deepEqual(first.partialFingerprints, { primaryLocationLineHash: "fp", "saber/fingerprint": "fp" });
  assert.equal(JSON.stringify(doc).includes("file://"), false);
});

test("a finding without a line still has a GitHub location, and paths stay inside the repo", () => {
  const doc = sarif(view({
    findings: [
      finding({ line: undefined, endLine: undefined, path: "/src/a b.java" }),
      finding({ fingerprint: "url", path: "https://example.com/a b", line: undefined }),
      finding({ fingerprint: "out", path: "/src/foo/../../etc/passwd", line: undefined }),
      finding({ fingerprint: "abs", path: "/work/app/lib/x.py", line: 3, endLine: 5 }),
    ],
  }));
  const uris = doc.runs[0].results.map((r) => r.locations[0].physicalLocation);
  assert.equal(uris[0].artifactLocation.uri, "a%20b.java");
  assert.equal(uris[0].region.startLine, 1);
  assert.equal(uris[0].region.startColumn, 1);
  assert.equal(uris[1].artifactLocation.uri, "https://example.com/a%20b");
  assert.equal(uris[2].artifactLocation.uri.includes(".."), false);
  assert.equal(uris[2].artifactLocation.uri.startsWith("/"), false);
  assert.equal(uris[3].artifactLocation.uri, "lib/x.py");
  assert.equal(uris[3].region.endLine, 5);
});

test("active decisions are suppressions; expired, revoked and control characters are not", () => {
  const doc = sarif(view({
    findings: [
      finding({ fingerprint: "ok", title: "bad\u0000 title\nline" }),
      finding({ fingerprint: "old" }),
      finding({ fingerprint: "gone" }),
      finding({ fingerprint: "open" }),
    ],
    decisions: new Map([
      ["ok", decision({ kind: "false_positive", reason: "test\u0000 fixture" })],
      ["old", decision({ expires: "2026-01-01T00:00:00.000Z" })],
      ["gone", decision({ kind: "revoked" })],
    ]),
  }));
  const [kept, expired, revoked, open] = doc.runs[0].results;
  assert.equal(kept.message.text, "bad title line");
  assert.equal(kept.suppressions?.[0].kind, "external");
  assert.equal(kept.suppressions?.[0].status, "accepted");
  assert.equal(kept.suppressions?.[0].justification, "false positive: test fixture");
  assert.equal(kept.suppressions?.[0].properties?.["saber:kind"], "false_positive");
  assert.equal(expired.suppressions, undefined);
  assert.equal(revoked.suppressions, undefined);
  assert.equal(open.suppressions, undefined);
  assert.equal(strings(doc).some((s) => controls.test(s)), false);
});

test("verdicts, KEV and EPSS are properties, and coverage gaps fail the invocation", () => {
  const tools: ToolRun[] = [
    { tool: "opengrep", domain: "code", status: "ran", findings: 1, ms: 1 },
    { tool: "osv-scanner", domain: "supply-chain", status: "failed", detail: "timed\u0000 out", findings: 0, ms: 1 },
    { tool: "syft", domain: "supply-chain", status: "partial", detail: "SBOM has no components", findings: 0, ms: 1 },
    { tool: "checkov", domain: "build", status: "skipped", detail: "no docker", findings: 0, ms: 0 },
    { tool: "bandit", domain: "code", status: "not-applicable", detail: "no Python found", findings: 0, ms: 0 },
  ];
  const plan: Plan = { hash: "plan", steps: [], uncovered: ["helm charts"] };
  const doc = sarif(view({
    run: { id: 1, target: "/work/app", startedAt: now.toISOString(), plan, tools },
    findings: [finding({ kev: true, epss: 0.97, fingerprint: "fp" })],
    verdicts: new Map([["fp", verdict({ verdict: "true_positive", reasoning: "reaches a sink" })]]),
  }));
  const props = doc.runs[0].results[0].properties;
  assert.equal(props["saber:kev"], true);
  assert.equal(props["saber:epss"], 0.97);
  assert.equal(props["saber:verdict"], "true_positive");
  assert.equal(props["saber:verdict:reasoning"], "reaches a sink");
  assert.equal(doc.runs[0].invocations[0].executionSuccessful, false);
  const notes = doc.runs[0].invocations.flatMap((i) => i.toolExecutionNotifications ?? []).map((n) => n.message.text);
  assert.ok(notes.some((t) => t.includes("osv-scanner") && t.includes("failed")));
  assert.ok(notes.some((t) => t.includes("syft") && t.includes("partial")));
  assert.ok(notes.some((t) => t.includes("checkov") && t.includes("skipped")));
  assert.ok(notes.some((t) => t.includes("not covered: helm charts")));
  assert.equal(notes.some((t) => t.includes("bandit")), false);
  assert.equal(strings(doc).some((s) => controls.test(s)), false);
});

test("a run with no coverage gap reports a successful execution", () => {
  const doc = sarif(view({
    run: {
      id: 1, target: "/work/app", startedAt: now.toISOString(),
      plan: { hash: "plan", steps: [], uncovered: [] },
      tools: [
        { tool: "opengrep", domain: "code", status: "ran", findings: 0, ms: 1 },
        { tool: "bandit", domain: "code", status: "not-applicable", detail: "no Python found", findings: 0, ms: 0 },
      ],
    },
  }));
  assert.equal(doc.runs[0].invocations.every((i) => i.executionSuccessful), true);
  assert.equal(doc.runs[0].invocations.flatMap((i) => i.toolExecutionNotifications ?? []).length, 0);
});

const cdx = (over: Record<string, unknown> = {}) => JSON.stringify({
  bomFormat: "CycloneDX", specVersion: "1.6", ...over,
});

test("no SBOM is an error that says why syft did not run", () => {
  assert.throws(() => toSbom(view()), (err: unknown) => {
    assert.ok(err instanceof Error);
    assert.match(err.message, /syft/);
    assert.match(err.message, /lockfiles/);
    assert.match(err.message, /image/);
    return true;
  });
});

test("SBOMs merge, de-duplicate, and lose container paths", () => {
  const raw = [
    cdx({
      metadata: { component: { type: "application", name: "/src", "bom-ref": "root" } },
      components: [{
        type: "library", name: "left-pad", version: "1.3.0", purl: "pkg:npm/left-pad@1.3.0", "bom-ref": "pkg:npm/left-pad@1.3.0",
        properties: [{ name: "syft:location:0:path", value: "/src/package-lock.json" }],
        evidence: { occurrences: [{ location: "/src/package-lock.json" }] },
      }, {
        type: "library", name: "glibc", version: "2.38", purl: "pkg:deb/debian/glibc@2.38", "bom-ref": "glibc",
        properties: [{ name: "syft:location:0:path", value: "/usr/src/app" }],
      }],
      dependencies: [{ ref: "root", dependsOn: ["pkg:npm/left-pad@1.3.0"] }],
    }),
    cdx({
      components: [{
        type: "library", name: "left-pad", version: "1.3.0", purl: "pkg:npm/left-pad@1.3.0", "bom-ref": "dup", description: "pad\u0000text",
      }, {
        type: "library", name: "ms", version: "2.0.0", purl: "pkg:npm/ms@2.0.0", "bom-ref": "pkg:npm/ms@2.0.0",
      }],
      dependencies: [{ ref: "dup", dependsOn: ["pkg:npm/ms@2.0.0"] }],
    }),
  ];
  const v = view({
    sboms: [{ tool: "syft", data: raw[0] }, { tool: "syft-image", data: raw[1] }],
    run: {
      id: 1, target: "/work/app", startedAt: now.toISOString(),
      plan: { hash: "plan", steps: [], uncovered: ["helm charts"] },
      tools: [{ tool: "syft", domain: "supply-chain", status: "partial", detail: "missing a lockfile", findings: 0, ms: 1 }],
    },
  });
  const bom = toSbom(v) as {
    specVersion: string;
    serialNumber: string;
    metadata: { component: { name: string }; properties: { name: string; value: string }[] };
    components: { name: string; "bom-ref": string; description?: string; properties?: { value: string }[] }[];
    dependencies: { ref: string; dependsOn?: string[] }[];
    compositions: { aggregate: string }[];
  };
  assert.equal(bom.specVersion, "1.6");
  assert.equal(bom.metadata.component.name, "app");
  assert.deepEqual(bom.components.map((c) => c.name).sort(), ["glibc", "left-pad", "ms"]);
  const pad = bom.components.find((c) => c.name === "left-pad")!;
  assert.equal(pad["bom-ref"], "pkg:npm/left-pad@1.3.0");
  assert.equal(pad.description, "padtext");
  assert.equal(pad.properties?.[0].value, "package-lock.json");
  assert.equal(bom.components.find((c) => c.name === "glibc")!.properties?.[0].value, "/usr/src/app");
  assert.ok(bom.dependencies.find((d) => d.ref === "pkg:npm/left-pad@1.3.0")?.dependsOn?.includes("pkg:npm/ms@2.0.0"));
  assert.equal(bom.compositions[0].aggregate, "incomplete");
  assert.match(bom.metadata.properties.find((p) => p.name === "saber:coverage")!.value, /incomplete/);
  assert.equal(strings(bom).some((s) => s === "/src" || s.startsWith("/src/") || s.includes("file:///src")), false);
  assert.equal(strings(bom).some((s) => controls.test(s)), false);
  assert.equal((toSbom(v) as { serialNumber: string }).serialNumber, bom.serialNumber);
  assert.equal(v.sboms[0].data, raw[0]);
});

test("a complete scan does not claim a complete inventory", () => {
  const bom = toSbom(view({ sboms: [{ tool: "syft", data: cdx({ components: [] }) }] })) as {
    compositions: { aggregate: string }[];
    metadata: { properties: { value: string }[] };
  };
  assert.equal(bom.compositions[0].aggregate, "unknown");
  assert.match(bom.metadata.properties[0].value, /not a claim/);
  assert.throws(() => toSbom(view({ sboms: [{ tool: "syft", data: "{" }] })), /not valid JSON/);
  assert.throws(() => toSbom(view({ sboms: [{ tool: "syft", data: '{"bomFormat":"SPDX"}' }] })), /not CycloneDX/);
});

test("VEX states come from a person's decision, and link to the SBOM component", () => {
  const v = view({
    sboms: [{
      tool: "syft",
      data: cdx({
        components: [{
          type: "library", name: "left-pad", version: "1.3.0", purl: "pkg:npm/left-pad@1.3.0", "bom-ref": "pkg:npm/left-pad@1.3.0",
          properties: [{ name: "syft:location:0:path", value: "/src/package-lock.json" }],
        }],
      }),
    }],
    findings: [
      finding({
        fingerprint: "dep", category: "dependency", ruleId: "CVE-2021-1", title: "pad\u0000bug", severity: "high",
        path: "/src/package-lock.json", cwe: "CWE-400", kev: true, epss: 0.4,
        package: { name: "left-pad", version: "1.3.0", ecosystem: "npm", fixed: "1.3.1" },
        aliases: ["GHSA-xxxx"],
      }),
      finding({ fingerprint: "code", category: "sast", title: "not a dependency" }),
      finding({
        fingerprint: "other", category: "dependency", ruleId: "CVE-2024-9", severity: "medium", path: "package-lock.json",
        package: { name: "left-pad", version: "1.3.0", ecosystem: "npm" },
      }),
    ],
    decisions: new Map([["dep", decision({ kind: "false_positive", reason: "not\u0000shipped" })]]),
    verdicts: new Map([["other", verdict()]]),
  });
  const doc = toVex(v, now) as {
    vulnerabilities: {
      id: string;
      affects: { ref: string }[];
      analysis: { state: string; justification?: string; response?: string[]; detail?: string };
      properties: { name: string; value: string }[];
      recommendation?: string;
    }[];
    components: { "bom-ref": string }[];
  };
  assert.deepEqual(doc.vulnerabilities.map((item) => item.id), ["CVE-2021-1", "CVE-2024-9"]);
  assert.equal(doc.vulnerabilities[0].affects[0].ref, "pkg:npm/left-pad@1.3.0");
  assert.ok(doc.components.some((c) => c["bom-ref"] === "pkg:npm/left-pad@1.3.0"));
  assert.equal(doc.vulnerabilities[0].analysis.state, "not_affected");
  assert.equal(doc.vulnerabilities[0].analysis.justification, undefined);
  assert.equal(doc.vulnerabilities[0].analysis.detail, "not shipped");
  assert.equal(doc.vulnerabilities[0].recommendation, "Upgrade left-pad to 1.3.1.");
  assert.equal(doc.vulnerabilities[1].analysis.state, "in_triage");
  assert.equal(doc.vulnerabilities[1].analysis.justification, undefined);
  assert.equal(doc.vulnerabilities[1].properties.find((p) => p.name === "saber:verdict")?.value, "false_positive");
  assert.equal(JSON.stringify(doc).includes("code_not_present"), false);
  assert.equal(strings(doc).some((s) => controls.test(s)), false);
});

test("accepted risk is exploitable and will not be fixed; expired decisions do not count", () => {
  const dep = (fingerprint: string): Finding => finding({
    fingerprint, category: "dependency", ruleId: "CVE-1", path: "package-lock.json",
    package: { name: "left-pad", version: "1.0.0", ecosystem: "npm" },
  });
  const doc = toVex(view({
    findings: [dep("keep"), dep("old"), dep("model")],
    decisions: new Map([
      ["keep", decision({ reason: "dev only" })],
      ["old", decision({ expires: "2020-01-01T00:00:00.000Z", reason: "was accepted" })],
    ]),
    verdicts: new Map([["model", verdict({ verdict: "true_positive" })]]),
  }), now) as { vulnerabilities: { analysis: { state: string; response?: string[]; detail?: string; justification?: string }; properties: { name: string; value: string }[] }[] };
  assert.equal(doc.vulnerabilities[0].analysis.state, "exploitable");
  assert.deepEqual(doc.vulnerabilities[0].analysis.response, ["will_not_fix"]);
  assert.equal(doc.vulnerabilities[0].analysis.detail, "dev only");
  assert.equal(doc.vulnerabilities[1].analysis.state, "in_triage");
  assert.equal(doc.vulnerabilities[1].properties.find((p) => p.name === "saber:decision-active")?.value, "false");
  assert.equal(doc.vulnerabilities[2].analysis.state, "in_triage");
  assert.equal(doc.vulnerabilities[2].analysis.justification, undefined);
  assert.notEqual(doc.vulnerabilities[2].analysis.state, "not_affected");
});
