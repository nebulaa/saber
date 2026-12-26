export type Severity = "critical" | "high" | "medium" | "low" | "info";
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export type Domain = "code" | "supply-chain" | "build";
export type Category = "sast" | "secret" | "dependency" | "iac" | "dockerfile" | "ci" | "suppression";

export interface Finding {
  fingerprint: string;
  tools: string[];
  domain: Domain;
  category: Category;
  ruleId: string;
  title: string;
  severity: Severity;
  cwe?: string;
  /** Path relative to the scanned root. */
  path: string;
  line?: number;
  endLine?: number;
  package?: { name: string; version: string; ecosystem: string; fixed?: string };
  aliases?: string[];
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
  network: "none" | "bridge";
  /** Destinations that receive data from the target, shown to the user. */
  sends?: string;
  entrypoint?: string;
  /** Why the tool does not apply, or undefined if it does. */
  notApplicable(ctx: ToolContext): string | undefined;
  /** Source is mounted at /src (read-only), results go to /out. */
  args(ctx: ToolContext): string[];
  okExitCodes: number[];
  /** Result file inside /out. When stdout is true, stdout is saved there. */
  output: string;
  stdout?: boolean;
  parse(raw: string, exitCode: number): ParseResult;
}

export type ToolStatus = "ran" | "partial" | "failed" | "skipped" | "not-applicable";

export interface ToolRun {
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
}
