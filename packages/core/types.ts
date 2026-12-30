export type Severity = "critical" | "high" | "medium" | "low" | "info";
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

/** Coverage notes that describe what a kind of scan is, not something this run missed. */
export const SCOPE_NOTES = {
  targets: "running systems (web, image, cloud, LLM) are separate targets and are not covered by a source scan",
  dirs: "git history, node_modules and virtualenvs are not scanned",
  hosts: "node and control-plane host settings (need the Kubescape operator or kube-bench)",
  logins: "pages behind a login are only tested if the tool can reach them without one",
};

export type Domain = "code" | "supply-chain" | "build" | "artifact" | "test" | "cloud" | "ai";
export type Category = "sast" | "secret" | "dependency" | "license" | "iac" | "dockerfile" | "ci" | "suppression" | "dast" | "cloud" | "ai" | "model";

export type TargetKind = "source" | "image" | "web" | "llm" | "k8s" | "cloud";
/** passive sends nothing to a live system; light sends normal requests; intrusive sends attacks. */
export type Intrusiveness = "passive" | "light" | "intrusive";

export interface Scope {
  authorization: string;
  /** Hosts that may be tested, as `host` or `host:port`. */
  allow: string[];
  intrusive?: boolean;
  maxMinutes?: number;
  /** Requests per second. */
  rateLimit?: number;
}

export interface Target {
  kind: TargetKind;
  /** What the user typed, minus the prefix: directory, image ref, URL, profile or context. */
  ref: string;
  /** Source directory: the target for `source`, or `--source` alongside a web target. */
  dir?: string;
  scope?: Scope;
}

export interface Finding {
  fingerprint: string;
  tools: string[];
  domain: Domain;
  category: Category;
  ruleId: string;
  title: string;
  severity: Severity;
  cwe?: string;
  /** Path relative to the scanned root, or a URL or resource id for live targets. */
  path: string;
  line?: number;
  endLine?: number;
  package?: { name: string; version: string; ecosystem: string; fixed?: string };
  aliases?: string[];
  /** On CISA's Known Exploited Vulnerabilities list. */
  kev?: boolean;
  /** EPSS: estimated chance of exploitation in the next 30 days, 0 to 1. */
  epss?: number;
  /** Why the finding was ranked down: test code, vendored code, development dependency. */
  context?: string;
}

export type RawFinding = Omit<Finding, "fingerprint" | "tools" | "domain">;

export interface ParseResult {
  findings: RawFinding[];
  /** Non-empty when the tool ran but could not cover everything. */
  problems: string[];
}

export interface Fingerprint {
  root: string;
  languages: string[];
  manifests: string[];
  dockerfiles: string[];
  iac: string[];
  workflows: string[];
  models: string[];
  files: number;
}

export interface ToolContext {
  target: Target;
  /** Describes the source directory; empty for targets without one. */
  fingerprint: Fingerprint;
  offline: boolean;
}

export interface ToolAdapter {
  id: string;
  domain: Domain;
  /** Key into saber.lock.json images. */
  image: string;
  /** Extra locked assets to mount read-only: asset key to container path. */
  mounts?: Record<string, string>;
  /** `target` reaches a live system: bridge, or the host network for loopback targets. */
  network: "none" | "bridge" | "target";
  targets: TargetKind[];
  intrusiveness?: Intrusiveness;
  /** Tools run stage by stage; later stages can read what earlier ones left in /shared. */
  stage?: number;
  /** Names of host environment variables passed into the container, when set. */
  env?: string[];
  /** A directory kept between scans, mounted at /cache. Only tools that read nothing from the target may write it. */
  cache?: { name: string; write?: boolean };
  /** Read-only host paths, such as a kubeconfig. */
  hostMounts?(ctx: ToolContext): [from: string, to: string][];
  /** Files written into /src before the run, such as a scan plan. */
  inputs?(ctx: ToolContext): Record<string, string>;
  /** Override for tools that need longer than the default 10 minutes. */
  timeoutMinutes?: number;
  /** Destinations that receive data from the target, shown to the user. */
  sends?: string;
  entrypoint?: string;
  /** Why the tool does not apply, or undefined if it does. */
  notApplicable(ctx: ToolContext): string | undefined;
  /** The input is mounted at /src (read-only), results go to /out. */
  args(ctx: ToolContext): string[];
  okExitCodes: number[];
  /** Result file inside /out. When stdout is true, stdout is saved there. */
  output: string;
  stdout?: boolean;
  /** The result file is a CycloneDX SBOM, kept with the run. */
  sbom?: boolean;
  parse(raw: string, exitCode: number): ParseResult;
}

export type ToolStatus = "ran" | "partial" | "failed" | "skipped" | "not-applicable";

export interface ToolRun {
  /** Digest of every problem behind a `partial`; `detail` is truncated. */
  problems?: string;
  tool: string;
  domain: Domain;
  status: ToolStatus;
  detail?: string;
  findings: number;
  ms: number;
}

export interface PlanStep {
  tool: string;
  domain: Domain;
  action: "run" | "skip" | "not-applicable";
  reason?: string;
  image?: string;
  args?: string[];
}

export interface Plan {
  hash: string;
  steps: PlanStep[];
  /** Things found in the target that nothing in this version scans. */
  uncovered: string[];
  /** Which exploit data ranked this run. */
  intel?: { kevVersion: string; epssModel: string; epssDate: string };
}
