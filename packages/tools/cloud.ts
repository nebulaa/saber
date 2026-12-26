import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import type { ParseResult, RawFinding, Severity, ToolAdapter, ToolContext } from "../core/types.ts";

const SEVERITY: Record<string, Severity> = { fatal: "critical", critical: "critical", high: "high", medium: "medium", low: "low", informational: "info" };
const severity = (s: unknown) => SEVERITY[String(s).toLowerCase()] ?? "medium";
const line = (s: unknown) => String(s).split("\n").join(" ").slice(0, 200);

type Mount = [from: string, to: string];
const mount = (from: string, to: string): Mount[] => (existsSync(from) ? [[resolve(from), to]] : []);

const PROVIDERS = ["aws", "azure", "gcp"];

/**
 * Prowler exits normally when single API calls are refused and only logs it, so this
 * runs it and puts the logged errors next to the findings for the parser.
 */
const WRAPPER = `
import json, os, re, subprocess, sys
code = subprocess.call(["/home/prowler/.venv/bin/prowler", *sys.argv[1:], "--log-level", "ERROR", "--log-file", "/tmp/prowler.log"])
errors = []
if os.path.exists("/tmp/prowler.log"):
    for line in open("/tmp/prowler.log", errors="replace"):
        m = re.search(r'"level": "(?:ERROR|CRITICAL)".*?"message": "(.*)"}', line)
        if m: errors.append(m.group(1)[:200])
if os.path.exists("/out/results.ocsf.json"):
    with open("/out/results.ocsf.json") as f: findings = json.load(f)
    with open("/out/saber.json", "w") as f: json.dump({"errors": errors, "findings": findings}, f)
sys.exit(code)
`;

function parseProwler(raw: string): ParseResult {
  const doc = JSON.parse(raw);
  if (!Array.isArray(doc.findings) || !Array.isArray(doc.errors)) throw new Error("not a Prowler result");
  if (!doc.findings.length) throw new Error(`Prowler checked nothing${doc.errors.length ? `: ${line(doc.errors[0])}` : ""}`);
  const findings: RawFinding[] = [];
  for (const r of doc.findings) {
    if (typeof r.status_code !== "string") throw new Error("not an OCSF finding");
    // Muted findings have status "Suppressed". No mutelist is passed, so none are expected.
    if (r.status_code !== "FAIL") continue;
    const res = r.resources?.[0];
    const id = String(res?.uid || res?.name || r.cloud?.account?.uid || "account");
    const region = res?.region;
    findings.push({
      category: "cloud",
      ruleId: String(r.metadata?.event_code ?? r.finding_info?.uid),
      title: line(`${r.finding_info?.title}: ${r.status_detail || r.message || id}`),
      severity: severity(r.severity),
      // Region-level checks can name the same resource in every region.
      path: region && !id.includes(region) ? `${region}/${id}` : id,
    });
  }
  const problems: string[] = [];
  if (doc.errors.length) problems.push(`Prowler logged ${doc.errors.length} error(s), e.g. ${line(doc.errors[0])}`);
  return { findings, problems };
}

function prowler(provider: string, options: { env: string[]; args?: string[]; mounts?: () => Mount[] }): ToolAdapter {
  return {
    id: `prowler-${provider}`,
    domain: "cloud",
    image: "prowler",
    network: "target",
    targets: ["cloud"],
    intrusiveness: "light",
    timeoutMinutes: 60,
    env: options.env,
    hostMounts: options.mounts,
    // The image's prowler user owns the program, so this only starts when Saber runs as uid 1000.
    entrypoint: "/home/prowler/.venv/bin/python",
    notApplicable: (c) => {
      // Without this, a typo would skip every tool and look clean.
      if (!PROVIDERS.includes(c.target.ref)) throw new Error("cloud targets are cloud:aws, cloud:azure or cloud:gcp");
      return c.target.ref === provider ? undefined : `target is ${c.target.ref}`;
    },
    args: () => ["-I", "-c", WRAPPER, provider, ...(options.args ?? []),
      "--output-formats", "json-ocsf", "--output-directory", "/out", "--output-filename", "results", "--no-banner", "--no-color"],
    okExitCodes: [0, 3], // 3: failed checks
    output: "saber.json",
    parse: parseProwler,
  };
}

const aws = prowler("aws", {
  env: ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION"],
  // Keys in the environment are enough; the config directory is not exposed then.
  mounts: () => (process.env.AWS_ACCESS_KEY_ID ? [] : mount(join(homedir(), ".aws"), "/tmp/.aws")),
});

// The image has no `az`, so only a service principal works.
const azure = prowler("azure", {
  env: ["AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET", "AZURE_TENANT_ID"],
  args: ["--sp-env-auth"],
});

const gcp = prowler("gcp", {
  env: ["GOOGLE_APPLICATION_CREDENTIALS", "GOOGLE_CLOUD_PROJECT"],
  mounts: () => {
    const key = process.env.GOOGLE_APPLICATION_CREDENTIALS;
    // Mounted at the same path, so the variable stays valid inside the container.
    if (key) return mount(key, resolve(key));
    const adc = ".config/gcloud/application_default_credentials.json";
    return mount(join(homedir(), adc), `/tmp/${adc}`);
  },
});

/** Data only the Kubescape operator or a cloud API can supply; declared as uncovered in the plan. */
const unobtainable = (gvr: string, managed: boolean) =>
  gvr.startsWith("hostdata.kubescape.cloud/") || (!managed && gvr.endsWith("/ClusterDescribe"));

function parseKubescape(raw: string): ParseResult {
  const doc = JSON.parse(raw);
  const coverage = doc.scanCoverage;
  if (!Array.isArray(doc.results) || !doc.summaryDetails?.controls) throw new Error("not a Kubescape report");
  if (!doc.results.length) throw new Error("Kubescape examined no resources");
  const objects = new Map<string, any>((doc.resources ?? []).map((r: any) => [r.resourceID, r.object]));
  const findings: RawFinding[] = [];
  for (const result of doc.results) {
    const object = objects.get(result.resourceID);
    for (const c of result.controls ?? []) {
      if (c.status?.status !== "failed") continue;
      const failed = (c.rules ?? []).filter((r: any) => r.status === "failed");
      const accepted = failed.length > 0 && failed.every((r: any) => r.exception?.length);
      // Workloads are whole Kubernetes objects; RBAC subjects carry the name at the top level.
      const name = object?.metadata?.name ?? object?.name;
      const namespace = object?.metadata?.namespace ?? object?.namespace;
      const what = object?.kind && name ? `${object.kind} ${namespace ? `${namespace}/` : ""}${name}` : result.resourceID;
      findings.push({
        category: "cloud",
        ruleId: String(c.controlID),
        title: line(`${c.name}: ${what}`),
        severity: accepted ? "low" : severity(c.severity),
        context: accepted ? "accepted by a Kubescape default exception" : undefined,
        path: String(result.resourceID),
      });
    }
  }

  const managed = Boolean(doc.clusterCloudProvider);
  const missed = (coverage?.notEvaluatedControls ?? [])
    .filter((c: any) => !c.missingGVRs?.length || !c.missingGVRs.every((g: string) => unobtainable(g, managed)))
    .map((c: any) => c.controlID);
  const unread = (coverage?.failedGVRPulls ?? []).map((p: any) => String(p.gvr)).filter((g: string) => !unobtainable(g, managed));
  const problems: string[] = [];
  if (!coverage) problems.push("Kubescape reported no coverage information");
  if (unread.length) problems.push(`could not read: ${unread.join(", ")}`);
  if (missed.length) problems.push(`controls not evaluated: ${missed.join(", ")}`);
  return { findings, problems };
}

const kubeconfig = () => process.env.KUBECONFIG?.split(":")[0] || join(homedir(), ".kube/config");

const kubescape: ToolAdapter = {
  id: "kubescape",
  domain: "cloud",
  image: "kubescape",
  network: "target",
  targets: ["k8s"],
  intrusiveness: "light",
  timeoutMinutes: 30,
  hostMounts: () => mount(kubeconfig(), "/tmp/.kube/config"),
  notApplicable: () => undefined,
  // --host-scan=false: nothing is deployed to the cluster. --keep-local: nothing is uploaded.
  args: (c: ToolContext) => ["scan", "framework", "nsa,mitre", "--kubeconfig", "/tmp/.kube/config", `--kube-context=${c.target.ref}`,
    "--keep-local", "--host-scan=false", "--format", "json", "--format-version", "v2", "--output", "/out/results.json"],
  okExitCodes: [0],
  output: "results.json",
  parse: parseKubescape,
};

export const CLOUD_TOOLS: ToolAdapter[] = [aws, azure, gcp, kubescape];
