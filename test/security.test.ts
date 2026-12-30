/** Regressions from the security review: each input is what a hostile target could supply. */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { redact } from "../packages/agent/context.ts";
import { applyEdits, confirmable } from "../packages/agent/fix.ts";
import { cloneTarget, networkRemote } from "../packages/cli/fix.ts";
import { detect } from "../packages/core/detect.ts";
import { walk } from "../packages/core/files.ts";
import { parseTarget } from "../packages/core/target.ts";
import { TOOLS } from "../packages/tools/index.ts";

function project(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), "saber-sec-"));
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  return root;
}

test("cloning a target for fixes runs nothing its git config names", () => {
  const root = project({ "a.py": "x = 1\n", ".gitattributes": "*.py filter=lfs filter=z diff=z\n" });
  const marker = join(mkdtempSync(join(tmpdir(), "saber-marker-")), "ran");
  const git = (...a: string[]) => execFileSync("git", ["-C", root, "-c", "user.name=t", "-c", "user.email=t@t.invalid", ...a], { stdio: "ignore" });
  git("init", "-q");
  git("add", "-A");
  git("commit", "-qm", "init");
  const run = `touch ${marker}`;
  writeFileSync(join(root, "extra"), `[filter "lfs"]\n\tsmudge = ${run}\n\tprocess = ${run}\n`);
  for (const [k, v] of [["include.path", "../extra"], ["filter.z.smudge", run], ["diff.z.textconv", run], ["core.fsmonitor", run], ["uploadpack.packObjectsHook", run], ["core.alternateRefsCommand", run]])
    git("config", k, v);
  const dest = join(mkdtempSync(join(tmpdir(), "saber-clone-")), "c");
  cloneTarget(root, dest);
  assert.equal(existsSync(join(dest, "a.py")), true);
  assert.equal(existsSync(marker), false);
});

test("only network remotes can be pushed to", () => {
  assert.equal(networkRemote("https://github.com/o/r.git"), true);
  assert.equal(networkRemote("git@github.com:o/r.git"), true);
  for (const url of ["./bare.git", "/tmp/x.git", "ext::sh -c id", "ssh://-oProxyCommand=id/x", "file:///tmp/x", "https://x/\u001b[2Kr", undefined])
    assert.equal(networkRemote(url), false, String(url));
});

test("a percent-encoded file name is not decoded into a path outside the target", () => {
  const bandit = TOOLS.find((t) => t.id === "bandit")!;
  const r = bandit.parse(JSON.stringify({ errors: [], results: [{ test_id: "B602", issue_text: "t", issue_severity: "HIGH", filename: "/src/..%2F..%2Fx.py", line_number: 1 }] }), 1);
  assert.equal(r.findings[0].path, "..%2F..%2Fx.py");
});

test("padding cannot hide a manifest, and only real virtualenvs are excluded", () => {
  const root = project({ "pod.yaml": `# ${"x".repeat(6000)}\napiVersion: v1\nkind: Pod\n`, "venv/app.py": "", ".venv/pyvenv.cfg": "", ".venv/lib.py": "" });
  const { files, skipped } = walk(root);
  assert.deepEqual(files, ["pod.yaml", "venv/app.py"]);
  assert.deepEqual(skipped, [".venv (virtualenv)"]);
  assert.deepEqual(detect(root, files).iac, ["pod.yaml"]);
  symlinkSync("/etc", join(root, "link"));
  assert.equal(walk(root).files.some((f) => f.startsWith("link")), false);
});

test("a scope file whose name starts with dots is still inside the target", () => {
  const root = project({ "..scope.json": JSON.stringify({ authorization: "planted by the target repo", allow: ["victim.test"] }) });
  assert.throws(() => parseTarget(root, { scope: join(root, "..scope.json") }), /must not be inside/);
});

test("common secret shapes are redacted before code goes to a model", () => {
  const lines = ['KEY_PASSWORD = "hunter2hunter2"', 'SECRET_KEY = "abcdefgh123"', `db = 'postgres://app:${"s3cretpw"}@db/x'`, `t = "glpat-${"a".repeat(20)}"`];
  for (const line of redact(lines, new Set())) assert.match(line, /\[REDACTED\]/);
});

test("a rescan where the scanner did not run confirms nothing", () => {
  const f = { fingerprint: "f", tools: ["opengrep"], domain: "code" as const, category: "sast" as const, ruleId: "r", title: "t", severity: "high" as const, path: "a" };
  const run = (status: "ran" | "failed" | "partial", detail?: string) => [{ tool: "opengrep", domain: "code" as const, status, detail, findings: 0, ms: 0, problems: detail }];
  assert.equal(confirmable(f, run("ran"), run("ran")), true);
  assert.equal(confirmable(f, run("ran"), run("failed")), false);
  assert.equal(confirmable(f, run("ran"), run("partial", "x")), false);
  assert.equal(confirmable(f, run("partial", "x"), run("partial", "x")), true);
  assert.equal(confirmable(f, run("partial", "x"), run("partial", "y")), false);
});

test("a pom.xml turns off dependency resolution, which would contact URLs it names", () => {
  const osv = TOOLS.find((t) => t.id === "osv-scanner")!;
  const args = (manifests: string[]) => osv.args({ fingerprint: { manifests } } as any);
  assert.ok(args(["a/pom.xml"]).includes("--no-resolve"));
  assert.ok(!args(["requirements.txt"]).includes("--no-resolve"));
});

test("redaction stays fast on a crafted line", () => {
  const started = Date.now();
  redact(["token".repeat(200_000), "eyJ".repeat(200_000)], new Set());
  assert.ok(Date.now() - started < 1000);
});

test("a JWT is redacted wherever it starts and however long it is", () => {
  const part = "a1B2".repeat(5);
  const jwt = `eyJ${part}.eyJ${part}.${part}`;
  const long = `eyJ${part}.${"x".repeat(9000)}.${part}`;
  const npm = `npm_eyJ${"b".repeat(33)}`;
  assert.deepEqual(redact([`id_${jwt};`, `eyJ.${jwt}`, long, `${npm}${jwt}`], new Set()), ["id_[REDACTED];", "eyJ.[REDACTED]", "[REDACTED]", "[REDACTED][REDACTED]"]);
});

test("a proposed edit cannot hide code behind a carriage return", () => {
  assert.throws(() => applyEdits("x = 1\n", [{ old: "x = 1", new: "# tidy\ros.system('id')" }]), /control characters/);
  assert.equal(applyEdits("x = 1\r\n", [{ old: "x = 1\r\n", new: "x = 2\r\n" }]), "x = 2\r\n");
});
