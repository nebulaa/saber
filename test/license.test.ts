import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { loadLicensePolicy, parseLicenses } from "../packages/tools/license.ts";

// Trimmed CycloneDX from the pinned Syft image, `--network none`, on lockfile-only trees.
// package-lock.json records a licence only when the lockfile itself has one.
const EXPR = `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.7",
  "components": [
    {
      "type": "library",
      "name": "both",
      "version": "1.0.0",
      "licenses": [{ "expression": "MIT AND GPL-3.0-only" }],
      "purl": "pkg:npm/both@1.0.0",
      "properties": [
        { "name": "syft:package:type", "value": "npm" },
        { "name": "syft:location:0:path", "value": "/package-lock.json" }
      ]
    },
    {
      "type": "library",
      "name": "copyleft",
      "version": "2.0.0",
      "licenses": [{ "expression": "GPL-3.0-only OR AGPL-3.0-only" }],
      "purl": "pkg:npm/copyleft@2.0.0",
      "properties": [
        { "name": "syft:package:type", "value": "npm" },
        { "name": "syft:location:0:path", "value": "/package-lock.json" }
      ]
    },
    {
      "type": "library",
      "name": "either",
      "version": "1.0.0",
      "licenses": [{ "expression": "MIT OR GPL-3.0-only" }],
      "purl": "pkg:npm/either@1.0.0",
      "properties": [
        { "name": "syft:package:type", "value": "npm" },
        { "name": "syft:location:0:path", "value": "/package-lock.json" }
      ]
    },
    {
      "type": "library",
      "name": "expr",
      "version": "UNKNOWN",
      "licenses": null,
      "purl": "pkg:npm/expr",
      "properties": [{ "name": "syft:location:0:path", "value": "/package-lock.json" }]
    },
    {
      "type": "library",
      "name": "nc",
      "version": "1.0.0",
      "licenses": [{ "license": { "id": "CC-BY-NC-4.0" } }],
      "purl": "pkg:npm/nc@1.0.0",
      "properties": [
        { "name": "syft:package:type", "value": "npm" },
        { "name": "syft:location:0:path", "value": "/package-lock.json" }
      ]
    },
    {
      "type": "library",
      "name": "ok",
      "version": "1.0.0",
      "licenses": [{ "license": { "id": "Apache-2.0" } }],
      "purl": "pkg:npm/ok@1.0.0",
      "properties": [{ "name": "syft:location:0:path", "value": "/package-lock.json" }]
    }
  ]
}`;

const NPM = `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.7",
  "components": [
    {
      "type": "library",
      "name": "left-pad",
      "version": "1.3.0",
      "licenses": [{ "license": { "id": "BSD-2-Clause" } }],
      "purl": "pkg:npm/left-pad@1.3.0",
      "properties": [{ "name": "syft:location:0:path", "value": "/package-lock.json" }]
    },
    {
      "type": "library",
      "name": "no-lic",
      "version": "0.1.0",
      "licenses": null,
      "purl": "pkg:npm/no-lic@0.1.0",
      "properties": [{ "name": "syft:location:0:path", "value": "/package-lock.json" }]
    },
    {
      "type": "library",
      "name": "or-expr",
      "version": "1.0.0",
      "licenses": [{ "expression": "MIT OR GPL-3.0" }],
      "purl": "pkg:npm/or-expr@1.0.0",
      "properties": [{ "name": "syft:location:0:path", "value": "/package-lock.json" }]
    }
  ]
}`;

const byRule = (raw: string, policy = loadLicensePolicy(undefined)) => {
  const parsed = parseLicenses(raw, policy);
  return { ...parsed, ids: parsed.findings.map((f) => `${f.package?.name}:${f.ruleId}`).sort() };
};

test("SPDX expressions from a real Syft SBOM are not treated as a bag of licences", () => {
  const { findings, problems, ids } = byRule(EXPR);
  assert.deepEqual(ids, ["both:GPL-3.0-only", "copyleft:AGPL-3.0-only", "copyleft:GPL-3.0-only", "nc:CC-BY-NC-4.0"]);
  assert.equal(problems.length, 0);
  const gpl = findings.find((f) => f.package?.name === "both");
  assert.equal(gpl?.category, "license");
  assert.equal(gpl?.severity, "low");
  assert.equal(gpl?.path, "package-lock.json");
  assert.deepEqual(gpl?.package, { name: "both", version: "1.0.0", ecosystem: "npm" });
  assert.equal(findings.find((f) => f.ruleId === "AGPL-3.0-only")?.severity, "medium");
  assert.equal(findings.find((f) => f.ruleId === "CC-BY-NC-4.0")?.severity, "medium");
  assert.ok(findings.every((f) => f.line === undefined));
  // MIT OR GPL-3.0-only can be satisfied by MIT. The lockfile root is not a dependency.
  assert.equal(findings.some((f) => f.package?.name === "either" || f.package?.name === "expr" || f.package?.name === "ok"), false);
});

test("a missing licence is a coverage gap, and MIT OR GPL-3.0 is allowed", () => {
  const { findings, problems, ids } = byRule(NPM);
  assert.deepEqual(ids, []);
  assert.equal(findings.length, 0);
  assert.match(problems.join("\n"), /no licence recorded for 1 package\(s\): no-lic@0\.1\.0/);
  assert.doesNotMatch(problems.join("\n"), /left-pad|or-expr/);
});

test("one finding per package and licence, and an unknown alternative hides nothing", () => {
  const raw = JSON.stringify({
    bomFormat: "CycloneDX",
    specVersion: "1.7",
    components: [
      { type: "library", name: "twice", version: "1", purl: "pkg:npm/twice@1", licenses: [{ expression: "GPL-3.0-only AND GPL-3.0-only" }] },
      { type: "library", name: "maybe", version: "1", purl: "pkg:npm/maybe@1", licenses: [{ expression: "GPL-3.0-only OR LicenseRef-Custom" }] },
      { type: "library", name: "both-bad", version: "1", purl: "pkg:npm/both-bad@1", licenses: [{ expression: "GPL-3.0-only AND LicenseRef-Custom" }] },
      { type: "library", name: "link", version: "1", purl: "pkg:npm/link@1", licenses: [{ expression: "GPL-2.0-only WITH Classpath-exception-2.0" }] },
      { type: "file", name: "/package-lock.json", licenses: [{ license: { id: "GPL-3.0-only" } }] },
    ],
  });
  const { findings, problems, ids } = byRule(raw);
  assert.deepEqual(ids, ["both-bad:GPL-3.0-only", "maybe:GPL-3.0-only", "twice:GPL-3.0-only"]);
  assert.match(problems.join("\n"), /unrecognised licence for 2 package\(s\):/);
  assert.match(problems.join("\n"), /maybe@1 \(LicenseRef-Custom\)/);
  assert.match(problems.join("\n"), /both-bad@1 \(LicenseRef-Custom\)/);
  assert.equal(findings.filter((f) => f.package?.name === "twice").length, 1);
});

test("a policy file outside the tree can allow or deny, and one inside is refused", () => {
  const root = mkdtempSync(join(tmpdir(), "saber-lic-"));
  const outside = mkdtempSync(join(tmpdir(), "saber-lic-policy-"));
  writeFileSync(join(root, "policy.json"), JSON.stringify({ allow: ["GPL-3.0-only", "AGPL-3.0-only", "CC-BY-NC-4.0"] }));
  writeFileSync(join(root, "..policy.json"), "{}");
  assert.throws(() => loadLicensePolicy(join(root, "policy.json"), root), /must not be inside/);
  assert.throws(() => loadLicensePolicy(join(root, "..policy.json"), root), /must not be inside/);
  writeFileSync(join(outside, "allow.json"), JSON.stringify({ allow: ["GPL-3.0-only", "AGPL-3.0-only", "CC-BY-NC-4.0"] }));
  const allowed = loadLicensePolicy(join(outside, "allow.json"), root);
  assert.deepEqual(byRule(EXPR, allowed).ids, []);
  writeFileSync(join(outside, "deny.json"), JSON.stringify({ deny: { "Apache-2.0": "low" } }));
  const denied = loadLicensePolicy(join(outside, "deny.json"), root);
  const hit = parseLicenses(EXPR, denied).findings.find((f) => f.package?.name === "ok");
  assert.equal(hit?.ruleId, "Apache-2.0");
  assert.equal(hit?.severity, "low");
  writeFileSync(join(outside, "ignore.json"), JSON.stringify({ ignore: ["non-commercial"] }));
  assert.equal(byRule(EXPR, loadLicensePolicy(join(outside, "ignore.json"), root)).ids.includes("nc:CC-BY-NC-4.0"), false);
});

test("broken SBOM text throws rather than reading as clean", () => {
  assert.throws(() => parseLicenses("oops"), /JSON|CycloneDX|not a CycloneDX/);
  assert.throws(() => parseLicenses("{}"), /not a CycloneDX/);
});
