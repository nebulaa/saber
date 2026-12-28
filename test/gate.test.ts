import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { gzipSync } from "node:zlib";
import { merge } from "../packages/core/findings.ts";
import { rankByContext } from "../packages/core/noise.ts";
import { parseLicenses } from "../packages/tools/license.ts";
import { gate, isActive, loadBaselineFile, parseExpiry, type Decision } from "../packages/core/gate.ts";
import { groupDependencies } from "../packages/core/group.ts";
import { enrich, loadIntel, parseIntel } from "../packages/core/intel.ts";
import { openStore } from "../packages/core/store.ts";
import type { Finding } from "../packages/core/types.ts";

const finding = (over: Partial<Finding> = {}): Finding => ({
  fingerprint: "a", tools: ["t"], domain: "code", category: "sast", ruleId: "r", title: "t", severity: "high", path: "a.py", ...over,
});
const now = new Date("2026-12-26T00:00:00Z");
const decision = (over: Partial<Decision> = {}): Decision => ({ kind: "accepted", reason: "r", by: "x", at: now.toISOString(), ...over });

test("accepted risk counts again once it expires or is revoked", () => {
  assert.equal(isActive(decision({ expires: "2027-01-01T00:00:00Z" }), now), true);
  assert.equal(isActive(decision({ expires: "2026-12-01T00:00:00Z" }), now), false);
  assert.equal(isActive(decision({ kind: "revoked" }), now), false);
});

test("expiry input is validated, not rolled over", () => {
  assert.equal(parseExpiry("30d", now), "2027-01-25T00:00:00.000Z");
  assert.equal(parseExpiry("2027-03-01", now), "2027-03-01T23:59:59.000Z");
  for (const bad of ["2027-02-31", "soon", "2020-01-01", "0d"]) assert.throws(() => parseExpiry(bad, now), bad);
});

test("only new and undecided findings fail the gate", () => {
  const findings = ["a", "b", "c"].map((fingerprint) => finding({ fingerprint }));
  const g = gate(findings, { failOn: "high", baseline: new Set(["a"]), decisions: new Map([["b", decision()]]), now });
  assert.deepEqual(g.failing.map((f) => f.fingerprint), ["c"]);
  assert.deepEqual([g.baselined, g.decided], [1, 1]);
});

test("a baseline never hides known-exploited or malicious packages", () => {
  const findings = [finding({ fingerprint: "a", kev: true }), finding({ fingerprint: "b", ruleId: "MAL-2026-1" })];
  assert.equal(gate(findings, { failOn: "high", baseline: new Set(["a", "b"]) }).failing.length, 2);
});

test("the scanned project cannot supply its own baseline", () => {
  const root = mkdtempSync(join(tmpdir(), "saber-base-"));
  mkdirSync(join(root, "src"));
  const text = JSON.stringify({ version: 1, target: "x", createdAt: "", fingerprints: ["a"] });
  writeFileSync(join(root, "src", "b.json"), text);
  writeFileSync(join(root, "b.json"), text);
  assert.throws(() => loadBaselineFile(join(root, "src", "b.json"), join(root, "src")), /inside/);
  assert.deepEqual(loadBaselineFile(join(root, "b.json"), join(root, "src")).fingerprints, ["a"]);
});

test("exploit data marks known-exploited CVEs through aliases", () => {
  const intel = parseIntel(
    JSON.stringify({ catalogVersion: "v1", vulnerabilities: [{ cveID: "CVE-2021-44228" }] }),
    "#model_version:v5,score_date:2026-12-26T00:00:00Z\ncve,epss,percentile\nCVE-2021-44228,0.97,0.99\n",
  );
  const f = enrich(finding({ ruleId: "GHSA-x", aliases: ["CVE-2021-44228"] }), intel);
  assert.deepEqual([f.kev, f.epss], [true, 0.97]);
  assert.equal(enrich(finding(), intel).epss, undefined);
  assert.throws(() => parseIntel('{"vulnerabilities":[]}', "<html>"), /exploit data/);
});

test("a known-exploited advisory leads its package group", () => {
  const dep = (ruleId: string, severity: Finding["severity"], kev?: boolean) =>
    finding({ category: "dependency", ruleId, severity, kev, package: { name: "p", version: "1", ecosystem: "npm" } });
  const [g] = groupDependencies([dep("A", "critical"), dep("B", "medium", true), dep("C", "critical")]);
  assert.deepEqual([g.kev, g.example, g.severity], [true, "B", "critical"]);
});

test("decisions are appended and the latest one applies", () => {
  process.env.SABER_HOME = mkdtempSync(join(tmpdir(), "saber-home-"));
  const store = openStore();
  store.saveDecision("t", "a", decision());
  store.saveDecision("t", "a", decision({ kind: "revoked" }));
  assert.equal(store.decisions("t").get("a")?.kind, "revoked");
  assert.equal(store.decisions("other").size, 0);
});

test("a new, worse finding cannot take over an excused fingerprint", () => {
  const at = (line: number, severity: Finding["severity"], ruleId = "r", cwe = "CWE-89") =>
    ({ category: "sast" as const, ruleId, title: "t", severity, cwe, path: "a.py", line });
  const scan = (...findings: ReturnType<typeof at>[]) => merge([{ tool: "t", domain: "code", findings }], () => "run(q)");
  const [old] = scan(at(10, "medium"));
  const head = scan(at(10, "medium"), at(40, "high"));
  const g = gate(head, { failOn: "high", baseline: new Set([old.fingerprint]) });
  assert.deepEqual(g.failing.map((f) => f.line), [40]);
  // Same weakness class and severity, different rule.
  const [other] = scan(at(40, "medium", "another"));
  assert.notEqual(other.fingerprint, old.fingerprint);
});

test("known-exploited is never ranked down and fails below the threshold", () => {
  const f = finding({ category: "dependency", kev: true, severity: "medium", path: "docs/package-lock.json" });
  assert.equal(rankByContext(f).severity, "medium");
  assert.equal(gate([f], { failOn: "critical", baseline: new Set(["a"]) }).failing.length, 1);
  assert.equal(gate([f], { failOn: "high", decisions: new Map([["a", decision()]]), now }).failing.length, 0);
});

test("missing or truncated exploit data is not usable", async () => {
  process.env.SABER_HOME = mkdtempSync(join(tmpdir(), "saber-intel-"));
  assert.equal((await loadIntel(true)).usable, false);
  mkdirSync(join(process.env.SABER_HOME, "intel"), { recursive: true });
  writeFileSync(join(process.env.SABER_HOME, "intel/kev.json"), JSON.stringify({ vulnerabilities: [{ cveID: "CVE-1" }] }));
  writeFileSync(join(process.env.SABER_HOME, "intel/epss.csv.gz"), gzipSync("#model_version:v,score_date:d\nCVE-2026-1,0.1,0.1\n"));
  assert.equal((await loadIntel(true)).usable, false);
});

test("an unrecognised licence term does not hide a denied one", () => {
  const sbom = (entry: object) => JSON.stringify({ bomFormat: "CycloneDX", components: [{ type: "library", name: "p", version: "1", purl: "pkg:npm/p@1", licenses: [entry] }] });
  for (const entry of [
    { expression: "AGPL-3.0-only OR NotARealLicense" },
    { expression: "GPL-3.0-only WITH Not-A-Real-Exception" },
    { license: { id: "AGPL-3.0-only OR NotARealLicense" } },
  ])
    assert.equal(parseLicenses(sbom(entry)).findings.length, 1, JSON.stringify(entry));
});
