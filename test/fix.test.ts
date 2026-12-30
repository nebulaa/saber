import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { test, type TestContext } from "node:test";
import { applyEdits, bumpRequirements, compareScans, indirectPackages, pinActions } from "../packages/agent/fix.ts";
import { cloneTarget, openPr, repoOf } from "../packages/cli/fix.ts";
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

test("a remote URL names its repository without its credentials", () => {
  for (const url of ["https://github.com/o/r.git", "https://user:token@github.com/o/r", "git@github.com:o/r.git", "ssh://git@github.com:22/o/r.git"])
    assert.equal(repoOf(url), "github.com/o/r", url);
  assert.equal(repoOf("https://example.com/just-one"), undefined);
});

/** A local bare repository that git reaches as https://github.com/acme/app, and a gh that records its arguments. */
function hosted(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), "saber-pr-"));
  const [bare, work, tree, calls] = ["origin.git", "work", "tree", "calls"].map((n) => join(dir, n));
  const git = (at: string, ...a: string[]) => execFileSync("git", ["-C", at, ...a], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
  const old = { ...process.env };
  t.after(() => { process.env = old; });
  writeFileSync(join(dir, "gitconfig"), `[user]\n\tname = t\n\temail = t@t.invalid\n[init]\n\tdefaultBranch = main\n[url "${bare}"]\n\tinsteadOf = https://github.com/acme/app\n`);
  writeFileSync(join(dir, "gh"), `#!/bin/sh\nprintf '%s\\n' "$@" >> "${calls}"\n[ "$1" = repo ] && echo PRIVATE || echo https://github.com/acme/app/pull/1\n`);
  chmodSync(join(dir, "gh"), 0o755);
  process.env = { ...old, GIT_CONFIG_GLOBAL: join(dir, "gitconfig"), PATH: `${dir}${delimiter}${old.PATH}` };
  git(dir, "init", "-q", "--bare", bare);
  git(dir, "init", "-q", work);
  const commit = (at: string, text: string) => {
    writeFileSync(join(at, "a.py"), text);
    git(at, "add", "a.py");
    git(at, "commit", "-qm", text);
  };
  commit(work, "x = 1");
  git(work, "remote", "add", "origin", "https://github.com/acme/app");
  git(work, "push", "-q", "origin", "main");
  const said: string[] = [];
  const raise = async (answer: string | undefined, pr?: boolean) => {
    const { origin, scanned } = cloneTarget(work, tree);
    git(tree, "checkout", "-q", "-b", "saber/fix-1");
    commit(tree, "x = 2");
    await openPr({ tree, origin, scanned, branch: "saber/fix-1", title: "Fix", body: "b" }, { pr, log: (s) => said.push(s), out: (s) => said.push(s) }, answer === undefined ? undefined : async () => answer);
  };
  return {
    git, work, commit, said, raise,
    calls: () => (existsSync(calls) ? readFileSync(calls, "utf8").split("\n") : []),
    branches: () => git(bare, "for-each-ref", "--format=%(refname:short)").split("\n"),
  };
}

test("a fix is raised as a draft pull request on the scanned repository", async (t) => {
  const h = hosted(t);
  await h.raise("yes");
  assert.deepEqual(h.branches(), ["main", "saber/fix-1"]);
  const calls = h.calls();
  const after = (flag: string) => calls[calls.indexOf(flag) + 1];
  assert.equal(after("--repo"), "github.com/acme/app");
  assert.equal(after("--base"), "main");
  assert.ok(calls.includes("--draft"));
  assert.deepEqual(h.said, ["https://github.com/acme/app/pull/1"]);
});

test("the pull request targets the scanned branch when origin has it", async (t) => {
  const h = hosted(t);
  h.git(h.work, "checkout", "-q", "-b", "feature");
  h.commit(h.work, "x = 3");
  h.git(h.work, "push", "-q", "origin", "feature");
  await h.raise("yes");
  const calls = h.calls();
  assert.equal(calls[calls.indexOf("--base") + 1], "feature");
});

test("nothing is pushed without a typed yes, or without a terminal", async (t) => {
  for (const answer of ["y", undefined]) {
    const h = hosted(t);
    await h.raise(answer);
    assert.deepEqual(h.branches(), ["main"]);
    assert.equal(h.calls().includes("create"), false);
  }
});

test("commits the user has not pushed are not published with a fix", async (t) => {
  const h = hosted(t);
  h.commit(h.work, "private = 1");
  await h.raise("yes");
  assert.deepEqual(h.branches(), ["main"]);
  assert.match(h.said.join(), /not on origin yet/);
});

test("--pr fails when no pull request can be raised", async (t) => {
  await assert.rejects(hosted(t).raise(undefined, true), /interactive terminal/);
});
