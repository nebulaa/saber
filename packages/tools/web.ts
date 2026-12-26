import { SEVERITIES, type ParseResult, type RawFinding, type Severity, type ToolAdapter, type ToolContext } from "../core/types.ts";

/** Requests per second when the scope file sets none. */
const RATE = 50;
const rate = (c: ToolContext) => c.target.scope?.rateLimit ?? RATE;
/** The runner stops a tool after this long; scans are told to finish earlier. */
const minutes = (c: ToolContext) => Math.min(c.target.scope?.maxMinutes ?? 10, 10);
const intrusive = (c: ToolContext) => c.target.scope?.intrusive === true;

/** Text from a live target: one line, no control characters, bounded. */
const tidy = (s: unknown, max = 200) => String(s).replace(/[\x00-\x1f\x7f-\x9f]+/g, " ").slice(0, max);

/** A URL without query values or credentials, which can hold session tokens. */
function location(uri: string, param?: string): string {
  const u = new URL(uri);
  return tidy(`${u.origin}${u.pathname}${param ? `?${param}=` : ""}`, 300);
}

const noir: ToolAdapter = {
  id: "noir",
  domain: "test",
  image: "noir",
  network: "none",
  targets: ["web"],
  intrusiveness: "passive",
  stage: 0,
  notApplicable: (c) => (c.target.dir ? undefined : "no --source directory"),
  args: (c) => [
    "sh", "-c", 'noir scan /src -u "$1" -f oas3 --no-log -o /out/openapi.json && cp /out/openapi.json /shared/openapi.json',
    "sh", c.target.ref,
  ],
  okExitCodes: [0],
  output: "openapi.json",
  parse(raw): ParseResult {
    const paths = Object.keys(JSON.parse(raw).paths ?? {});
    return { findings: [], problems: paths.length ? [] : ["Noir found no endpoints in the source"] };
  },
};

/** An Automation Framework plan. JSON is valid YAML. The OpenAPI job is added at run time. */
export function zapPlan(c: ToolContext): object {
  const url = new URL(c.target.ref);
  const base = `${url.origin}${url.pathname}`;
  const within = `${base.replace(/\/$/, "").replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}([/?#].*)?`;
  const active = intrusive(c);
  const total = minutes(c);
  return {
    env: {
      contexts: [{ name: "target", urls: [base], includePaths: [within] }],
      parameters: { failOnError: true, failOnWarning: false, progressToStdout: true },
    },
    jobs: [
      { type: "passiveScan-config", parameters: { maxAlertsPerRule: 10, scanOnlyInScope: true } },
      // Submitting forms changes data, so a light scan only follows links.
      { type: "spider", parameters: { context: "target", url: base, maxDuration: 1, postForm: active, processForm: active } },
      { type: "passiveScan-wait", parameters: { maxDuration: 1 } },
      ...(active
        ? [{ type: "activeScan", parameters: { context: "target", maxScanDurationInMins: Math.max(1, total - 4) } }]
        : []),
      { type: "report", parameters: { template: "traditional-json", reportDir: "/out", reportFile: "zap.json" } },
    ],
  };
}

/**
 * Runs inside the ZAP image. Adds Noir's routes to the plan, keeping only methods the
 * scope allows (never DELETE), and records ZAP's warnings in the report.
 */
const ZAP_WRAPPER = `
import json, os, re, socket, subprocess, sys
target, active, rate = sys.argv[1], sys.argv[2] == "active", sys.argv[3]
plan = json.load(open("/src/saber-zap.yaml"))
allowed = {"get", "head", "options"} | ({"post", "put", "patch"} if active else set())
if os.path.exists("/shared/openapi.json"):
    spec = json.load(open("/shared/openapi.json"))
    spec.pop("servers", None)
    paths = {}
    for path, ops in spec.get("paths", {}).items():
        kept = {m: {k: v for k, v in op.items() if k != "servers"} for m, op in ops.items() if m in allowed}
        if kept and path.startswith("/"):
            paths[path] = kept
    spec["paths"] = paths
    if paths:
        json.dump(spec, open("/tmp/openapi.json", "w"))
        plan["jobs"].insert(1, {"type": "openapi", "parameters": {"apiFile": "/tmp/openapi.json", "targetUrl": target, "context": "target"}})
json.dump(plan, open("/tmp/plan.yaml", "w"))
# On the host network ZAP's default port may be taken: ask for a free loopback one.
with socket.socket() as s:
    s.bind(("127.0.0.1", 0))
    port = str(s.getsockname()[1])
config = {"description": "saber", "enabled": "true", "regex": "true", "matchStr": ".*", "reqsPerSec": rate, "groupBy": "RULE"}
args = ["/zap/zap.sh", "-cmd", "-silent", "-dir", "/tmp/zap", "-host", "127.0.0.1", "-port", port, "-autorun", "/tmp/plan.yaml"]
for k, v in config.items():
    args += ["-config", "network.ratelimit.rules.rule(0).%s=%s" % (k, v)]
done = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
print(done.stdout, file=sys.stderr)
if os.path.exists("/out/zap.json"):
    report = json.load(open("/out/zap.json"))
    report["saberProblems"] = [l.strip() for l in done.stdout.splitlines() if l.startswith("Job ") and (" warning" in l.lower() or " error" in l.lower() or " failed" in l.lower())][:5]
    # ZAP stops at a time limit without saying so.
    for job in plan["jobs"]:
        limit = job["parameters"].get("maxScanDurationInMins" if job["type"] == "activeScan" else "maxDuration")
        took = re.search(r"Job %s finished, time taken: (\\d+):(\\d+):(\\d+)" % job["type"], done.stdout)
        if limit and took and int(took[1]) * 60 + int(took[2]) >= limit:
            report["saberProblems"].append("%s stopped at its %s minute limit" % (job["type"], limit))
    json.dump(report, open("/out/zap.json", "w"))
sys.exit(done.returncode)
`;

const RISK: Severity[] = ["info", "low", "medium", "high"];

const zap: ToolAdapter = {
  id: "zap",
  domain: "test",
  image: "zap",
  network: "target",
  targets: ["web"],
  intrusiveness: "light",
  stage: 1,
  entrypoint: "python3",
  notApplicable: () => undefined,
  inputs: (c) => ({ "saber-zap.yaml": JSON.stringify(zapPlan(c), null, 2) }),
  args: (c) => ["-I", "-c", ZAP_WRAPPER, c.target.ref, intrusive(c) ? "active" : "passive", String(rate(c))],
  // 2 means the plan finished with warnings, which the report carries.
  okExitCodes: [0, 2],
  output: "zap.json",
  parse(raw): ParseResult {
    const doc = JSON.parse(raw);
    if (!Array.isArray(doc.site)) throw new Error("not a ZAP report");
    const findings = new Map<string, RawFinding>();
    for (const site of doc.site) {
      for (const alert of site.alerts) {
        if (alert.confidence === "0") continue;
        for (const i of alert.instances) {
          // For header rules ZAP puts the header name in `param`: only real inputs belong in the URL.
          const input = i.param && (i.attack || new URL(i.uri).searchParams.has(i.param)) ? i.param : undefined;
          const path = location(i.uri, input);
          findings.set(`${alert.alertRef}|${path}`, {
            category: "dast",
            ruleId: `zap/${alert.alertRef}`,
            title: tidy(`${alert.name}${i.method ? ` (${i.method}${input ? ` ${input}` : ""})` : ""}`),
            severity: RISK[Number(alert.riskcode)] ?? "medium",
            cwe: Number(alert.cweid) > 0 ? `CWE-${alert.cweid}` : undefined,
            path,
          });
        }
      }
    }
    const problems: string[] = (doc.saberProblems ?? []).map((p: unknown) => tidy(p));
    if (!doc.site.length) problems.push("ZAP reported no site: the target may not have been reached");
    return { findings: [...findings.values()], problems };
  },
};

const TEMPLATE_DIRS = ["misconfiguration", "exposures", "technologies", "exposed-panels"];
/** Excluded always: denial of service, credential guessing, third-party callbacks and lookups. */
const NEVER = "dos,bruteforce,default-login,token-spray,osint,oast";
/** Excluded unless the scope file allows intrusive tests. */
const ATTACKS = "fuzz,fuzzing,intrusive,enum,enumeration,rce,sqli,ssrf,lfi,xxe,ssti,injection,file-upload,fileupload,auth-bypass,xss";

/**
 * Runs inside the nuclei image. Some templates send requests to another port or to a
 * third-party host, or use forbidden methods (in raw requests too), so they are excluded. Ends the
 * output with a marker, so a run that stopped early never reads as clean.
 */
const NUCLEI_WRAPPER = `
target="$1"; hostport="$2"; seconds="$3"; methods="$4"; shift 4
cd /templates/http || exit 1
{
  grep -rlE '\\{\\{(Host|Hostname|BaseURL|RootURL)\\}\\}:([0-9]|\\{)|@Host: *[^{ ]|https?://\\{\\{Host\\}\\}([^:}]|$)' .
  grep -rlE "^[[:space:]]*(- )?(method: *)?($methods)([[:space:]]+[/{h]|[[:space:]]*$)" .
  find . -name '*.yaml' -exec awk '/^[[:space:]]*(- )?path:/{p=1;next} p && /^[[:space:]]*- /{if ($0 ~ /^[[:space:]]*-[[:space:]]*.?https?:\\/\\/[A-Za-z0-9]/) print FILENAME; next} {p=0}' {} +
} | sort -u | sed 's|^\\./|/templates/http/|' > /tmp/exclude.txt
cd /tmp
timeout "$seconds" nuclei -u "$target" -et /tmp/exclude.txt -ud /templates -pt http -jsonl -or -ot -ni -duc -dr -nc -timeout 5 "$@" 2>/tmp/log
code=$?
cat /tmp/log >&2
problem() { printf '{"saberProblem":"%s"}\\n' "$1"; }
case $code in
  0) ;;
  124|143) problem "nuclei ran out of time: not all templates were run" ;;
  *) exit $code ;;
esac
grep -qF "Skipped $hostport from target list" /tmp/log && problem "nuclei gave up on the target as unresponsive"
printf '{"saberDone":true}\\n'
`;

const nuclei: ToolAdapter = {
  id: "nuclei",
  domain: "test",
  image: "nuclei",
  mounts: { "nuclei-templates": "/templates" },
  network: "target",
  targets: ["web"],
  intrusiveness: "light",
  // After ZAP, so the two together stay within the rate limit.
  stage: 2,
  entrypoint: "sh",
  notApplicable: () => undefined,
  args(c) {
    const url = new URL(c.target.ref);
    const active = intrusive(c);
    return [
      "-c", NUCLEI_WRAPPER, "sh", c.target.ref, `${url.hostname}:${url.port || (url.protocol === "https:" ? 443 : 80)}`,
      String(minutes(c) * 60 - 30),
      // DELETE is never sent; a light scan sends nothing else that could change data either.
      active ? "DELETE" : "DELETE|POST|PUT|PATCH",
      ...[...TEMPLATE_DIRS, ...(active ? ["cves", "vulnerabilities"] : [])].flatMap((d) => ["-t", `/templates/http/${d}`]),
      "-etags", active ? NEVER : `${NEVER},${ATTACKS}`,
      "-rl", String(rate(c)),
    ];
  },
  okExitCodes: [0],
  output: "nuclei.jsonl",
  stdout: true,
  parse(raw): ParseResult {
    const rows = raw.split("\n").filter(Boolean).map((l) => JSON.parse(l));
    if (!rows.some((r) => r.saberDone)) throw new Error("nuclei output is incomplete");
    const findings = new Map<string, RawFinding>();
    for (const r of rows) {
      if (!r["template-id"]) continue;
      const rule = tidy(`nuclei/${r["template-id"]}${r["matcher-name"] ? `:${r["matcher-name"]}` : ""}`);
      const matched = String(r["matched-at"] ?? "");
      const path = location(/^https?:\/\//i.test(matched) ? matched : r.url);
      const cwe = /^cwe-\d+$/i.exec(r.info.classification?.["cwe-id"]?.[0] ?? "")?.[0];
      // Extracted values are left out: exposure templates extract live secrets.
      findings.set(`${rule}|${path}`, {
        category: "dast",
        ruleId: rule,
        title: tidy(`${r.info.name}${r["matcher-name"] ? `: ${r["matcher-name"]}` : ""}`),
        severity: SEVERITIES.includes(r.info.severity) ? r.info.severity : "info",
        cwe: cwe?.toUpperCase(),
        path,
      });
    }
    return { findings: [...findings.values()], problems: rows.flatMap((r) => (r.saberProblem ? [tidy(r.saberProblem)] : [])) };
  },
};

const schemathesis: ToolAdapter = {
  id: "schemathesis",
  domain: "test",
  image: "schemathesis",
  network: "target",
  targets: ["web"],
  // Sends malformed and state-changing requests.
  intrusiveness: "intrusive",
  stage: 3,
  notApplicable: (c) => (c.target.dir ? undefined : "no --source directory to build an API description from"),
  // Noir's description has no response schemas, so only server errors mean anything.
  args: (c) => [
    "run", "/shared/openapi.json", "--url", c.target.ref, "-c", "not_a_server_error",
    "--exclude-method", "DELETE", "--rate-limit", `${rate(c)}/s`, "-n", "50", "--max-redirects", "0",
    "--generation-database", "none", "--report", "json", "--report-json-path", "/out/report.json", "--no-color",
  ],
  okExitCodes: [0, 1],
  output: "report.json",
  parse(raw): ParseResult {
    const doc = JSON.parse(raw);
    const base = /--url (\S+)/.exec(doc.command)?.[1]?.replace(/\/$/, "");
    if (!base || !Array.isArray(doc.failures)) throw new Error("not a Schemathesis report");
    const findings = doc.failures.flatMap((f: any) =>
      f.operations.map((operation: string): RawFinding => {
        const [method, path] = operation.split(" ");
        return {
          category: "dast",
          ruleId: `schemathesis/${f.code}`,
          title: tidy(`${f.title} (${method})`),
          severity: "medium",
          path: location(`${base}${path}`),
        };
      }),
    );
    const problems = doc.errors.map((e: any) => tidy(e.message ?? e.title ?? "Schemathesis error"));
    if (!doc.complete) problems.push(tidy(`Schemathesis stopped early: ${doc.stop_reason}`));
    return { findings, problems };
  },
};

export const WEB_TOOLS: ToolAdapter[] = [noir, zap, nuclei, schemathesis];
