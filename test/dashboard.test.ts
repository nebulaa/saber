import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync } from "node:fs";
import { createServer, type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { coverage, toWork } from "../apps/dashboard/lib/actions.ts";
import { assessed, latestRun, type Assessed } from "../apps/dashboard/lib/db.ts";
import { afterScan, browserCommand } from "../packages/cli/after.ts";
import { freePort, scopeOf } from "../packages/cli/dashboard.ts";
import { openStore } from "../packages/core/store.ts";
import { SCOPE_NOTES, type Finding, type Plan } from "../packages/core/types.ts";

process.env.SABER_HOME = mkdtempSync(join(tmpdir(), "saber-dash-"));

let n = 0;
const finding = (over: Partial<Assessed> = {}): Assessed => ({
  fingerprint: (++n).toString(16).padStart(16, "0"), tools: ["opengrep"], domain: "code", category: "sast", ruleId: "r", title: "t", severity: "high", path: "a.py", line: 1, isNew: false, ...over,
});
const advisory = (fixed: string | undefined, over: Partial<Assessed> = {}) =>
  finding({ category: "dependency", path: "requirements.txt", line: undefined, package: { name: "lib", version: "1.0", ecosystem: "PyPI", fixed }, ...over });

test("the scope is the directory and its parents up to the repository root", () => {
  const top = realpathSync(mkdtempSync(join(tmpdir(), "saber-scope-")));
  const inner = join(top, "repo/src/deep");
  mkdirSync(inner, { recursive: true });
  assert.deepEqual(scopeOf(inner), [inner], "outside a repository, only the directory itself");
  mkdirSync(join(top, "repo/.git"));
  assert.deepEqual(scopeOf(inner), [inner, join(top, "repo/src"), join(top, "repo")]);
});

test("a scan goes on to triage and the dashboard only when a person is watching", () => {
  assert.deepEqual(afterScan({}, "source", true), { triage: true, dashboard: true });
  assert.deepEqual(afterScan({}, "image", true), { triage: false, dashboard: true });
  for (const opt of [{ "no-llm": true }, { offline: true }]) assert.deepEqual(afterScan(opt, "source", true), { triage: false, dashboard: true });
  const neither = { triage: false, dashboard: false };
  assert.deepEqual(afterScan({}, "source", false), neither);
  for (const opt of [{ json: true }, { failing: true }, { "scan-only": true }, { "new-only": true }, { baseline: "b.json" }]) assert.deepEqual(afterScan(opt, "source", true), neither);
});

test("a browser is opened only where there is one", () => {
  assert.equal(browserCommand({ DISPLAY: ":0" }, "6.6.0-microsoft-standard-WSL2")?.[0], "rundll32.exe");
  assert.deepEqual(browserCommand({ DISPLAY: ":0" }, "6.8.0-generic"), ["xdg-open"]);
  assert.equal(browserCommand({}, "6.8.0-generic"), undefined);
});

test("a port in use is skipped for a later free one", async () => {
  const busy = createServer();
  await new Promise<void>((done) => busy.listen(0, "127.0.0.1", done));
  const { port } = busy.address() as AddressInfo;
  try {
    // At the very top of the range there may be no later port to move to.
    if (port < 65535) assert.ok((await freePort(port)) > port);
  } finally {
    await new Promise((done) => busy.close(done));
  }
  assert.equal(await freePort(port), port);
});

test("only the scoped target's latest run is chosen, nearest directory first", () => {
  const store = openStore();
  const plan: Plan = { hash: "h", steps: [], uncovered: [] };
  const plain = ({ isNew: _, ...f }: Assessed): Finding => f;
  const old = plain(finding());
  store.saveRun("/repo", "2026-01-01T00:00:00Z", plan, [], [old]);
  const repo = store.saveRun("/repo", "2026-01-02T00:00:00Z", plan, [], [old, plain(finding({ fingerprint: "ff" }))]);
  const sub = store.saveRun("/repo/sub", "2026-01-03T00:00:00Z", plan, [], []);
  store.saveRun("/elsewhere", "2026-01-04T00:00:00Z", plan, [], []);
  assert.equal(latestRun(["/repo/other", "/repo"])?.id, repo);
  assert.equal(latestRun(["/repo/sub", "/repo"])?.id, sub);
  assert.equal(latestRun(["/unscanned"]), undefined);
  assert.deepEqual(assessed(repo).map((f) => f.isNew), [false, true]);
});

test("noise is left out and counted, but known-exploited and malicious packages never are", () => {
  const decision = { kind: "accepted" as const, reason: "r", by: "ada", at: "2026-01-01" };
  const work = toWork([
    finding(),
    finding({ severity: "low" }),
    finding({ severity: "low", context: "test code" }),
    finding({ verdict: "false_positive" }),
    finding({ decision }),
    advisory("2", { severity: "low", context: "test code", kev: true }),
    advisory("2", { severity: "low", ruleId: "MAL-1", package: { name: "evil", version: "1", ecosystem: "npm" } }),
  ], 7, "/repo");
  assert.deepEqual(work.actions.map((a) => a.title), ["Upgrade lib to 2", "Remove evil 1: known malicious", "t"]);
  assert.equal(work.hidden.reduce((sum, h) => sum + h.count, 0), 4);
  assert.equal(work.total, 7);
});

test("findings with one remedy become one action", () => {
  const { actions } = toWork([
    finding({ cwe: "CWE-89", ruleId: "x" }), finding({ cwe: "CWE-89", ruleId: "y", path: "b.py", severity: "critical" }),
    advisory("1.5"), advisory("1.10"), advisory("3", { severity: "low" }),
  ], 7, "/repo");
  assert.deepEqual(actions.map((a) => [a.title, a.places.length]), [["Use parameters in SQL queries", 2], ["Upgrade lib to 3", 2]]);
});

test("commands are offered only where saber fix can act, and only with safe ids", () => {
  const command = (f: Assessed, target = "/repo") => toWork([f], 7, target).actions[0].command;
  assert.equal(command(finding({ fingerprint: "00000000000000aa" })), "saber fix --run 7 00000000000000aa");
  assert.equal(command(finding({ fingerprint: "a; rm -rf ~" })), undefined);
  assert.equal(command(finding(), "image:x"), undefined);
  assert.equal(command(finding({ category: "secret" })), undefined);
  assert.equal(command(advisory("2", { path: "package-lock.json" })), undefined);
  assert.match(command(advisory("2"))!, /^saber fix --run 7 [0-9a-f]{16}$/);
});

test("coverage gaps are reported, standing scope notes are not", () => {
  const ran = { tool: "a", domain: "code" as const, status: "ran" as const, findings: 0, ms: 0 };
  const plan = (...uncovered: string[]): Plan => ({ hash: "h", steps: [], uncovered });
  assert.deepEqual(coverage({ tools: [ran], plan: plan(...Object.values(SCOPE_NOTES)) }), { ran: true, unfinished: 0, gaps: [] });
  const gap = "1 file(s) not scanned: big.bin (too large)";
  assert.deepEqual(coverage({ tools: [ran], plan: plan(SCOPE_NOTES.dirs, gap) }).gaps, [gap]);
  assert.equal(coverage({ tools: [{ ...ran, status: "not-applicable" }], plan: plan() }).ran, false);
  assert.equal(coverage({ tools: [ran, { ...ran, status: "failed" }], plan: plan() }).unfinished, 1);
});

test("an upgrade is never offered at or below the installed version", () => {
  const [action] = toWork([advisory("0.9")], 7, "/repo").actions;
  assert.equal(action.title, "Check lib 1.0: no newer fixed version listed");
  assert.equal(action.command, undefined);
});

test("an upgrade says which advisories it does not clear", () => {
  const [action] = toWork([advisory("2"), advisory(undefined, { severity: "critical", ruleId: "CVE-open" })], 7, "/repo").actions;
  assert.equal(action.title, "Upgrade lib to 2, but CVE-open stays");
  assert.match(action.step, /does not clear CVE-open/);
  assert.deepEqual([action.severity, action.unfixed], ["critical", ["CVE-open"]]);
});

test("a command that takes only some places says how many", () => {
  const many = Array.from({ length: 15 }, () => finding({ cwe: "CWE-89" }));
  assert.equal(toWork(many, 7, "/repo").actions[0].covers, 12);
  assert.equal(toWork(many.slice(0, 12), 7, "/repo").actions[0].covers, undefined);
});

test("findings left out are labelled with their own context", () => {
  const { hidden } = toWork([finding({ severity: "low", context: "development dependency" }), finding({ severity: "low", context: "test code" })], 7, "/repo");
  assert.deepEqual(hidden.map((h) => h.reason).sort(), ["development dependency", "test code"]);
});

test("licence findings are not listed as vulnerable packages", () => {
  const licence = finding({ category: "license", ruleId: "AGPL-3.0", severity: "medium", line: undefined, path: "package-lock.json", package: { name: "lib", version: "1.0", ecosystem: "npm" } });
  const [action] = toWork([licence], 7, "/repo").actions;
  assert.deepEqual([action.kind, action.title, action.command], ["licences", "Review packages under AGPL-3.0", undefined]);
});
