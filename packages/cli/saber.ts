#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { userInfo } from "node:os";
import { join } from "node:path";
import { parseArgs } from "node:util";
import { afterScan, interactive } from "./after.ts";
import { dashboard } from "./dashboard.ts";
import { fix } from "./fix.ts";
import { gate, isActive, loadBaselineFile, parseExpiry, type Baseline } from "../core/gate.ts";
import { opencodeBackend } from "../agent/opencode.ts";
import { review, selectChunks } from "../agent/review.ts";
import { triageable, triageFinding } from "../agent/triage.ts";
import { walk } from "../core/files.ts";
import { merge, rank } from "../core/findings.ts";
import { groupDependencies } from "../core/group.ts";
import { assetProblem, dockerProblem, imageProblem, loadLock, pull } from "../core/lock.ts";
import { prepare, scan, targetKey } from "../core/scan.ts";
import { loadView } from "../core/view.ts";
import { toFailing } from "../export/failing.ts";
import { toHtml } from "../export/report.ts";
import { toSarif } from "../export/sarif.ts";
import { toSbom } from "../export/sbom.ts";
import { toVex } from "../export/vex.ts";
import { openStore } from "../core/store.ts";
import { SEVERITIES, type Finding, type Severity, type ToolRun } from "../core/types.ts";
import { serve } from "../mcp/server.ts";
import { targetFilter, unmatched } from "../mcp/data.ts";
import { TOOLS } from "../tools/index.ts";

const USAGE = `saber plan <target>              show what would run
saber scan <target>              run the scanners; at a terminal, then triage (sends code to
                                 the model) and open the dashboard

  <target>  ./dir | image:name:tag | https://app (with --scope) | llm:url | k8s:context | cloud:aws

saber triage [--run N]           have the model judge findings (sends code to it)
saber review [--run N]           have the model look for logic flaws (sends source files)
saber findings [--run N]         list findings
saber report [--out <file>]      HTML report to hand to a customer or auditor
saber sbom [--out <file>]        CycloneDX list of the components in a run
saber export sarif|vex           SARIF for code scanning, or CycloneDX VEX
saber accept <id> --reason <r>   accept a finding's risk (--expires 90d; --false-positive)
saber revoke <id> --reason <r>   undo a decision
saber baseline [--out <file>]    mark a run's findings as known, for --new-only
saber fix [id...]                fix findings in a separate clone, then offer a draft PR on
                                 the same repository
saber dashboard [dir]            what to fix in this repository, in a local web UI (read-only)
saber mcp --target <t> | --all   serve results to other apps over MCP (stdio, read-only)
saber tools pull [group...]      download pinned scanners and rules (core image web ai cloud)
saber doctor                     check what can run here

  --offline              skip tools that need the network
  --skip-venv            do not report skipped virtualenvs as incomplete coverage
  --new-only             exit 2 only for findings that are not in the baseline
  --baseline <file>      baseline kept outside the scanned code (implies --new-only)
  --reason <text>        accept, revoke: why
  --expires <when>       accept: 90d or YYYY-MM-DD (default 90d; false positives do not expire)
  --false-positive       accept: record it as not a real flaw
  --license-policy <file>  amend the built-in licence lists; keep it outside the scanned code
  --scope <file>         JSON scope file authorizing tests of a live target
  --source <dir>         source of a web target, to discover its endpoints
  --severity <level>     show this level and above (default: low)
  --fail-on <level>      exit 2 at this level and above (default: high)
  --limit <n>            triage at most n findings, review n file chunks (default: 25)
  --scan-only            scan: stop after the results, without triage or the dashboard
  --failing              scan: print compact JSON of only the findings that fail, and coverage
                         (instead of --json)
  --no-pr                fix: keep the fix in the clone, without offering a pull request
  --pr                   fix: exit 1 if a pull request cannot be opened
  --no-llm               scan: skip triage; fix: only what needs no model
  --port <n>             dashboard port, or the next free one (default: 4411)
  --target <t>           mcp: a directory or target whose results are shared; repeatable
  --all                  mcp: share the results of every target
  --model <id>           OpenCode model (default: claude-agent/sonnet)
  --json                 machine-readable output

Exit codes: 0 clean, 1 error, 2 findings, 4 incomplete coverage.`;

const { values: opt, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    offline: { type: "boolean", default: false },
    scope: { type: "string" },
    source: { type: "string" },
    json: { type: "boolean", default: false },
    severity: { type: "string", default: "low" },
    "fail-on": { type: "string", default: "high" },
    limit: { type: "string", default: "25" },
    model: { type: "string" },
    run: { type: "string" },
    pr: { type: "boolean", default: false },
    "no-pr": { type: "boolean", default: false },
    port: { type: "string", default: "4411" },
    "no-llm": { type: "boolean", default: false },
    "scan-only": { type: "boolean", default: false },
    failing: { type: "boolean", default: false },
    "skip-venv": { type: "boolean", default: false },
    target: { type: "string", multiple: true },
    all: { type: "boolean", default: false },
    "new-only": { type: "boolean", default: false },
    baseline: { type: "string" },
    reason: { type: "string" },
    expires: { type: "string" },
    "false-positive": { type: "boolean", default: false },
    out: { type: "string" },
    "license-policy": { type: "string" },
    help: { type: "boolean", default: false },
  },
});

function level(name: string): Severity {
  if (!SEVERITIES.includes(name as Severity)) throw new Error(`unknown severity: ${name}`);
  return name as Severity;
}

/**
 * Findings, messages and diffs come from the target. Control characters are shown as
 * escapes, never dropped: a removed carriage return can turn live code into a comment.
 */
const clean = (s: string) =>
  s.replace(/\r\n/g, "\n").replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
/** A file name or message with a newline must not be able to draw fake output. */
const one = (s: string) => s.replace(/[\r\n\t\u2028\u2029]+/g, " ");
const out = (s = "") => console.log(clean(s));
const log = (s: string) => console.error(clean(s));

const incomplete = (tools: ToolRun[]) => tools.some((t) => ["failed", "partial", "skipped"].includes(t.status));

function printCoverage(tools: ToolRun[], uncovered: string[]) {
  out("\nCoverage");
  for (const t of tools) out(`  ${t.status.padEnd(14)} ${t.tool.padEnd(12)} ${t.status === "ran" ? `${t.findings} result(s)` : one(t.detail ?? "")}`);
  for (const u of uncovered) out(`  not covered    ${one(u)}`);
}

function printFindings(runId: number, findings: Finding[]) {
  const store = openStore();
  const min = rank(level(opt.severity));
  const decisions = store.decisions(store.run(runId)!.target);
  const shown = findings.filter((f) => rank(f.severity) <= min);
  for (const f of shown.filter((f) => f.category !== "dependency")) {
    const v = store.verdict(runId, f.fingerprint);
    const d = decisions.get(f.fingerprint);
    out(`${f.severity.toUpperCase().padEnd(9)}${f.fingerprint}  ${one(f.path)}${f.line ? `:${f.line}` : ""}${f.context ? `  (${f.context})` : ""}${f.kev ? "  [KNOWN EXPLOITED]" : ""}`);
    out(`         ${one(f.title).slice(0, 110)}  [${f.tools.join("+")}]`);
    if (isActive(d)) out(`         => ${d.kind} by ${one(d.by)}${d.expires ? ` until ${d.expires.slice(0, 10)}` : ""}: ${one(d.reason)}`);
    if (v) out(`         => ${v.verdict}${v.override ? ` (${v.override})` : ""}${v.reasoning ? `: ${one(v.reasoning)}` : ""}`);
  }
  const groups = groupDependencies(shown);
  for (const g of groups) {
    out(`${g.severity.toUpperCase().padEnd(9)}${one(g.name)} ${one(g.version)}  ${one(g.path)}${g.context ? `  (${g.context})` : ""}${g.kev ? "  [KNOWN EXPLOITED]" : ""}`);
    out(`         ${g.count} advisor${g.count === 1 ? "y" : "ies"}, e.g. ${one(g.example)}${g.epss === undefined ? "" : `; highest EPSS ${(g.epss * 100).toFixed(1)}%`}${g.fixed ? `; upgrade to ${one(g.fixed)} or later` : "; no fixed version listed"}`);
  }
  const hidden = findings.length - shown.length;
  const deps = shown.filter((f) => f.category === "dependency").length;
  out(`\n${shown.length - deps} finding(s)${deps ? `, ${deps} dependency advisories in ${groups.length} package(s)` : ""}${hidden ? `, ${hidden} below ${opt.severity}` : ""}`);
}

/** Who made a decision, for the audit trail. A label, not authentication. */
function whoami(): string {
  try {
    // Global config only: the scanned repository must not choose the name.
    return execFileSync("git", ["config", "--global", "user.name"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim() || userInfo().username;
  } catch {
    return userInfo().username;
  }
}

function lastRun() {
  const store = openStore();
  const run = store.run(opt.run ? Number(opt.run) : undefined);
  if (!run) throw new Error("no such run; scan something first");
  return { store, run, findings: store.findings(run.id) };
}

function limitOption(): number {
  const limit = Number(opt.limit);
  if (!Number.isInteger(limit) || limit < 1) throw new Error("--limit must be a positive whole number");
  return limit;
}

function portOption(): number {
  const port = Number(opt.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("--port must be between 1 and 65535");
  return port;
}

const available = (cmd: string, ...args: string[]) => {
  try {
    execFileSync(cmd, args, { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
};

/** Has the model judge a run's findings, and returns how many it could not. */
async function triage(run: { id: number; target: string }, findings: Finding[]): Promise<number> {
  const store = openStore();
  const limit = limitOption();
  const eligible = findings.filter(triageable);
  const queue = eligible.slice(0, limit);
  const backend = opencodeBackend(opt.model);
  const { files } = walk(run.target);
  log(`Sending code for ${queue.length} of ${eligible.length} finding(s) to ${backend.model}. Secret findings are not sent.`);
  let failed = 0;
  let done = 0;
  const worker = async () => {
    for (let f = queue.shift(); f; f = queue.shift()) {
      try {
        const { verdict, cached } = await triageFinding(backend, run.target, files, f, findings, store.cachedVerdict(run.target, f.fingerprint));
        store.saveVerdict(run.id, run.target, f.fingerprint, verdict);
        done++;
        log(`${verdict.verdict.padEnd(15)}${one(f.path)}:${f.line}${cached ? " (cached)" : ""}`);
      } catch (e) {
        failed++;
        log(`triage failed     ${one(f.path)}:${f.line}: ${(e as Error).message}`);
      }
    }
  };
  await Promise.all([worker(), worker(), worker()]);
  out(`${done} judged, ${failed} failed, ${eligible.length - done - failed} not attempted`);
  return failed;
}

async function main(): Promise<number> {
  const [command, arg] = positionals;
  if (opt.help || !command || command === "help") {
    out(USAGE);
    return command || opt.help ? 0 : 1;
  }
  switch (command) {
    case "plan": {
      const { plan, ctx, target } = prepare(TOOLS, arg ?? ".", opt);
      const fingerprint = ctx.fingerprint;
      if (opt.json) out(JSON.stringify({ target, fingerprint, plan }, null, 2));
      else {
        out(`${target.kind}: ${target.ref}${target.dir && target.kind === "source" ? `\n${fingerprint.files} files; languages: ${fingerprint.languages.join(", ") || "none"}` : ""}\nplan ${plan.hash}\n`);
        for (const s of plan.steps) out(`  ${s.action.padEnd(15)}${s.tool.padEnd(13)}${s.reason ?? ""}`);
        for (const u of plan.uncovered) out(`  not covered    ${one(u)}`);
        for (const t of TOOLS) if (t.sends && plan.steps.find((s) => s.tool === t.id)?.action === "run") out(`\n${t.id} sends ${t.sends}`);
      }
      return 0;
    }
    case "scan": {
      level(opt["fail-on"]);
      const port = portOption();
      limitOption();
      // Read the baseline first, so a bad one fails before a long scan.
      const options = { ...opt, licensePolicy: opt["license-policy"] };
      const { target, ctx } = prepare(TOOLS, arg ?? ".", options);
      const baseline = opt.baseline
        ? loadBaselineFile(opt.baseline, ctx.target.dir)
        : opt["new-only"] ? openStore().baseline(targetKey(target)) : undefined;
      if (opt["new-only"] && !baseline) throw new Error("no baseline for this target; run `saber baseline` after a scan, or pass --baseline <file>");
      const result = await scan(TOOLS, arg ?? ".", options, (r) => r.status !== "not-applicable" && log(`${r.tool}: ${r.status}`));
      const store = openStore();
      const run = store.run(result.runId)!;
      const verdict = gate(result.findings, {
        failOn: level(opt["fail-on"]), decisions: store.decisions(run.target), baseline: baseline && new Set(baseline.fingerprints),
      });
      // Through `out`: its escapes are valid inside JSON strings, and keep the target's control characters off the terminal.
      if (opt.failing) out(toFailing(run.id, result.findings, verdict, store.decisions(run.target), run.tools, run.plan.uncovered));
      else if (opt.json) out(JSON.stringify({ run, findings: result.findings, failing: verdict.failing.map((f) => f.fingerprint) }, null, 2));
      else if (baseline) {
        out(`New since the baseline of ${baseline.createdAt.slice(0, 10)} (known-exploited and malicious packages always count):`);
        printFindings(run.id, verdict.open);
        printCoverage(run.tools, run.plan.uncovered);
        out(`\n${verdict.baselined} finding(s) already in the baseline, ${verdict.decided} decided\nrun ${run.id}, plan ${run.plan.hash}`);
      } else {
        printFindings(run.id, result.findings);
        printCoverage(run.tools, run.plan.uncovered);
        out(`\nrun ${run.id}, plan ${run.plan.hash}`);
      }
      let code = verdict.failing.length ? 2 : 0;
      // A pyvenv.cfg is enough to make any folder look like a virtualenv, so skipping one needs saying.
      if (incomplete(run.tools) || result.oversized || (result.virtualenvs && !opt["skip-venv"])) code = 4;
      const next = afterScan(opt, target.kind, interactive());
      // The scan is stored by now, so nothing below may change what it reports.
      try {
        if (next.triage && result.findings.some(triageable)) {
          out();
          if (available("opencode", "--version")) await triage(run, result.findings);
          else log("Not triaged: OpenCode is not installed (https://opencode.ai).");
        }
        if (next.dashboard) {
          out();
          await dashboard(port, target.dir, { page: target.kind === "source" ? "/" : `/runs/${run.id}`, open: true });
        }
      } catch (e) {
        log(`error: ${(e as Error).message}`);
      }
      return code;
    }
    case "accept":
    case "revoke": {
      const { run, findings, store } = lastRun();
      if (!arg) throw new Error(`usage: saber ${command} <id> --reason <text>`);
      const matches = findings.filter((f) => f.fingerprint.startsWith(arg));
      if (matches.length !== 1) throw new Error(`finding ${arg}: ${matches.length ? "ambiguous" : "not found"}`);
      const reason = opt.reason?.trim();
      if (!reason) throw new Error("--reason is required: it is what an auditor will read");
      const kind = command === "revoke" ? "revoked" : opt["false-positive"] ? "false_positive" : "accepted";
      const expires = command === "revoke" ? undefined
        : opt.expires ? parseExpiry(opt.expires) : kind === "accepted" ? parseExpiry("90d") : undefined;
      store.saveDecision(run.target, matches[0].fingerprint, { kind, reason, by: whoami(), at: new Date().toISOString(), expires });
      out(`${kind} ${matches[0].fingerprint}  ${one(matches[0].path)}${expires ? `; counts again after ${expires.slice(0, 10)}` : ""}`);
      return 0;
    }
    case "report":
    case "sbom":
    case "export": {
      if (command === "export" && arg !== "sarif" && arg !== "vex") throw new Error("usage: saber export sarif|vex [--out <file>]");
      const view = loadView(opt.run ? Number(opt.run) : undefined);
      const text = command === "report"
        ? toHtml(view)
        : `${JSON.stringify(command === "sbom" ? toSbom(view) : arg === "sarif" ? toSarif(view) : toVex(view), null, 2)}\n`;
      // A report belongs in a file; the machine formats can be piped.
      const file = opt.out ?? (command === "report" ? `saber-report-${view.run.id}.html` : undefined);
      // Not through `out`, which would rewrite characters inside JSON strings.
      if (!file) process.stdout.write(text);
      else {
        writeFileSync(file, text, { mode: 0o600 });
        log(`wrote ${file} from run ${view.run.id} of ${one(view.run.target)}`);
      }
      return 0;
    }
    case "baseline": {
      const { run, findings, store } = lastRun();
      const b: Baseline = { version: 1, target: run.target, createdAt: new Date().toISOString(), fingerprints: findings.map((f) => f.fingerprint) };
      if (opt.out) writeFileSync(opt.out, `${JSON.stringify(b, null, 2)}\n`);
      else store.saveBaseline(run.target, b);
      const gaps = incomplete(run.tools);
      out(`baseline of ${b.fingerprints.length} finding(s) from run ${run.id}${opt.out ? ` written to ${opt.out}` : " saved"}${gaps ? "\nwarning: that run had incomplete coverage, so later scans may report old findings as new" : ""}`);
      return 0;
    }
    case "findings": {
      const { run, findings, store } = lastRun();
      if (opt.json) out(JSON.stringify(findings.map((f) => ({ ...f, verdict: store.verdict(run.id, f.fingerprint) })), null, 2));
      else {
        printFindings(run.id, findings);
        printCoverage(run.tools, run.plan.uncovered);
      }
      return 0;
    }
    case "triage": {
      const { run, findings } = lastRun();
      return (await triage(run, findings)) ? 4 : 0;
    }
    case "review": {
      const { run, findings, store } = lastRun();
      const limit = limitOption();
      const chunks = selectChunks(run.target, walk(run.target).files, findings);
      const backend = opencodeBackend(opt.model);
      log(`Sending ${Math.min(limit, chunks.length)} of ${chunks.length} source chunk(s) to ${backend.model}.`);
      const r = await review(backend, chunks.slice(0, limit), (s) => log(one(s)));
      const found = merge([{ tool: "ai-review", domain: "code", findings: r.findings }], (path, line) => readFileSync(join(run.target, path), "utf8").split("\n")[line - 1] ?? "");
      // Where a scanner already reported the same weakness on the same line, keep the scanner's.
      const known = new Set(findings.map((f) => `${f.path}|${f.line}|${f.cwe}`));
      const added = store.addFindings(run.id, found.filter((f) => !known.has(`${f.path}|${f.line}|${f.cwe}`)));
      out(`${added} new finding(s) from AI review (model opinions, check them), ${r.rejected} rejected for bad citations, ${r.failed} chunk(s) failed, ${chunks.length - Math.min(limit, chunks.length)} not reviewed`);
      return r.failed ? 4 : 0;
    }
    case "fix": {
      if (opt.pr && opt["no-pr"]) throw new Error("use --pr or --no-pr, not both");
      const { run, findings } = lastRun();
      const limit = limitOption();
      // --offline alone means no network, so no pull request either.
      const pr = opt.pr || (opt["no-pr"] || opt.offline ? false : undefined);
      return fix(TOOLS, run, findings, {
        ids: positionals.slice(1), pr, limit, offline: opt.offline, licensePolicy: opt["license-policy"], log: (s) => log(one(s)), out,
        backend: opt["no-llm"] ? undefined : opencodeBackend(opt.model),
      });
    }
    case "dashboard": {
      return dashboard(portOption(), arg);
    }
    case "mcp": {
      // No default: whoever connects an app decides what it can read.
      if (opt.all === !!opt.target) throw new Error("say what to share: --target <dir or target> (repeatable), or --all");
      const allowed = opt.all ? "all" : targetFilter(opt.target!);
      const say = (s: string) => log(`saber mcp: ${one(s)}`);
      say(`read-only, over stdio; sharing ${allowed === "all" ? "every target" : [...allowed].join(", ")}`);
      for (const t of unmatched(allowed)) say(`warning: no scan is stored for ${t}`);
      await serve(process.stdin, process.stdout, allowed, say);
      return 0;
    }
    case "tools": {
      if (arg !== "pull") throw new Error("usage: saber tools pull [core|image|web|ai|cloud...]");
      const groups = positionals.slice(2);
      await pull(log, groups.length ? groups : undefined);
      out("tools ready");
      return 0;
    }
    case "doctor": {
      const lock = loadLock();
      let bad = 0;
      const check = (name: string, problem: string | undefined) => {
        if (problem) bad++;
        out(`  ${problem ? "FAIL" : "ok  "} ${name}${problem ? `: ${problem}` : ""}`);
      };
      const has = (cmd: string, ...args: string[]) => (available(cmd, ...args) ? undefined : `${cmd} is not available`);
      const docker = dockerProblem();
      check("docker", docker);
      check("git", has("git", "--version"));
      check("opencode (triage only)", has("opencode", "--version"));
      if (docker) out(`  --   ${Object.keys(lock.images).length} images not checked: Docker is needed`);
      else for (const [key, ref] of Object.entries(lock.images)) check(`image ${key}`, imageProblem(ref));
      for (const key of [...Object.keys(lock.files), ...Object.keys(lock.repos)]) check(`asset ${key}`, assetProblem(key, lock));
      return bad ? 1 : 0;
    }
    default:
      throw new Error(`unknown command: ${command}; run \`saber help\` for the list`);
  }
}

main().then(
  (code) => (process.exitCode = code),
  (e: Error) => {
    log(`error: ${e.message}`);
    process.exitCode = 1;
  },
);
