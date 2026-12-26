/** Which findings fail a scan, given what people have decided and what was already there. */
import { readFileSync, realpathSync } from "node:fs";
import { isAbsolute, relative } from "node:path";
import { rank } from "./findings.ts";
import type { Finding, Severity } from "./types.ts";

export interface Decision {
  kind: "accepted" | "false_positive" | "revoked";
  reason: string;
  by: string;
  at: string;
  /** After this the finding counts again. */
  expires?: string;
}

export const isActive = (d: Decision | undefined, now = new Date()): d is Decision =>
  !!d && d.kind !== "revoked" && (!d.expires || new Date(d.expires) > now);

/** `30d`, or a date. A date means the decision holds through the end of that day, UTC. */
export function parseExpiry(input: string, now = new Date()): string {
  const days = /^(\d{1,4})d$/.exec(input)?.[1];
  const date = days
    ? new Date(now.getTime() + Number(days) * 24 * 3600_000)
    : new Date(/^\d{4}-\d{2}-\d{2}$/.test(input) ? `${input}T23:59:59Z` : NaN);
  // `2027-02-31` would silently roll into March.
  if (Number.isNaN(date.getTime()) || (!days && !date.toISOString().startsWith(input))) throw new Error(`bad expiry: ${input} (use 90d or YYYY-MM-DD)`);
  if (date <= now) throw new Error("the expiry is in the past");
  return date.toISOString();
}

export interface Baseline {
  version: 1;
  target: string;
  createdAt: string;
  fingerprints: string[];
}

/** A baseline hides findings from the gate, so the scanned project must not be able to supply it. */
export function loadBaselineFile(path: string, scannedDir?: string): Baseline {
  const real = realpathSync(path);
  const rel = scannedDir ? relative(scannedDir, real) : "..";
  if (!(rel === ".." || rel.startsWith("../") || isAbsolute(rel))) throw new Error("the baseline file must not be inside the scanned directory");
  const b = JSON.parse(readFileSync(real, "utf8"));
  if (b.version !== 1 || !Array.isArray(b.fingerprints) || !b.fingerprints.every((f: unknown) => typeof f === "string"))
    throw new Error("not a Saber baseline file");
  return b as Baseline;
}

export interface Gate {
  /** New, undecided findings at or above the threshold. */
  failing: Finding[];
  /** Findings left after removing baselined and decided ones. */
  open: Finding[];
  baselined: number;
  decided: number;
}

export function gate(
  findings: Finding[],
  options: { failOn: Severity; baseline?: Set<string>; decisions?: Map<string, Decision>; now?: Date },
): Gate {
  let baselined = 0;
  let decided = 0;
  const open = findings.filter((f) => {
    if (isActive(options.decisions?.get(f.fingerprint), options.now)) return void decided++;
    // A known-malicious or actively exploited package is never "old news".
    if (options.baseline?.has(f.fingerprint) && !f.kev && !f.ruleId.startsWith("MAL-")) return void baselined++;
    return true;
  });
  // Known-exploited and malicious packages fail whatever the threshold; only a person's decision excuses them.
  const failing = open.filter((f) => f.category !== "suppression" && (f.kev || f.ruleId.startsWith("MAL-") || rank(f.severity) <= rank(options.failOn)));
  return { open, baselined, decided, failing };
}
