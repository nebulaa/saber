import assert from "node:assert/strict";
import { test } from "node:test";
import { applyEdits, bumpRequirements, compareScans, indirectPackages, pinActions } from "../packages/agent/fix.ts";
import type { Finding } from "../packages/core/types.ts";

test("an edit must match exactly one place and stay small", () => {
  assert.equal(applyEdits("a = 1\nb = 2\n", [{ old: "b = 2", new: "b = 3" }]), "a = 1\nb = 3\n");
  assert.throws(() => applyEdits("x\nx\n", [{ old: "x", new: "y" }]), /exactly one/);
  assert.throws(() => applyEdits("x\n", [{ old: "missing", new: "y" }]), /exactly one/);
  assert.throws(() => applyEdits("x\n", [{ old: "x", new: "\n".repeat(100) }]), /too large/);
  assert.throws(() => applyEdits("x\n", []), /no edits/);
});

const advisory = (name: string, version: string, fixed: string): Finding => ({
  fingerprint: name + fixed, tools: ["osv-scanner"], domain: "supply-chain", category: "dependency", ruleId: "CVE-1", title: "t",
  severity: "high", path: "requirements.txt", package: { name, version, ecosystem: "PyPI", fixed },
});

test("requirements are raised to the highest fix, keeping the rest of the line", () => {
  const r = bumpRequirements("Flask==0.12.2  # web\nrequests>=1\nother==1.0\n", [advisory("flask", "0.12.2", "1.0"), advisory("flask", "0.12.2", "2.2.5")]);
  assert.equal(r.text, "Flask==2.2.5  # web\nrequests>=1\nother==1.0\n");
  assert.equal(r.bumped.length, 1);
});

test("actions are pinned to a commit and already pinned ones are left alone", () => {
  const sha = "a".repeat(40);
  const r = pinActions(`      - uses: actions/checkout@v4\n      - uses: o/r@${"b".repeat(40)} # v1\n`, () => sha);
  assert.equal(r.text, `      - uses: actions/checkout@${sha} # v4\n      - uses: o/r@${"b".repeat(40)} # v1\n`);
});

test("editing a flagged line is neither a fix nor a new finding if the rule still fires", () => {
  const f = (fingerprint: string, ruleId: string): Finding => ({ fingerprint, ruleId, tools: ["x"], domain: "code", category: "sast", title: "t", severity: "high", path: "a.py" });
  const before = [f("1", "debug"), f("2", "shell")];
  const r = compareScans(before, [f("3", "debug")], before);
  assert.deepEqual(r.fixed.map((x) => x.fingerprint), ["2"]);
  assert.equal(r.introduced.length, 0);
  assert.equal(compareScans(before, [...before, f("4", "eval")], before).introduced.length, 1);
});

test("packages a requirements file never names are called out as indirect", () => {
  const found = [advisory("Flask", "0.12.2", "2.0"), advisory("urllib3", "1.23", "2.0")];
  assert.deepEqual(indirectPackages(found, () => "flask==3.0\n"), ["urllib3"]);
});
