import { notFound } from "next/navigation";
import type { ReactNode } from "react";
import type { Decision } from "../../../packages/core/gate.ts";
import type { Run } from "../../../packages/core/store.ts";
import type { Severity, ToolRun } from "../../../packages/core/types.ts";
import { run } from "./db.ts";
import { Shell, targetName } from "./shell.tsx";

export type Query = Promise<Record<string, string | string[] | undefined>>;

export const one = (v: string | string[] | undefined) => (typeof v === "string" ? v.slice(0, 200) : "");
export const pageNumber = (v: string | string[] | undefined) => Math.max(1, Math.min(1e6, Math.trunc(Number(one(v))) || 1));

export const label = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

export const incomplete = (tools: ToolRun[]) => tools.some((t) => ["failed", "partial", "skipped"].includes(t.status));

export async function loadRun(params: Promise<{ id: string }>): Promise<Run> {
  return run((await params).id) ?? notFound();
}

export const Sev = ({ s }: { s: Severity }) => <span className={`badge sev-${s}`}>{s}</span>;
export const VerdictBadge = ({ v }: { v?: string }) => (v ? <span className={`badge v-${v}`}>{v.replaceAll("_", " ")}</span> : <span className="muted">not triaged</span>);

export const epssPct = (epss: number) => `${(epss * 100).toFixed(1)}%`;

export function intelLine(run: Run): string {
  const i = run.plan.intel;
  return i
    ? `Ranked by CISA KEV ${i.kevVersion} and EPSS ${i.epssModel} (${i.epssDate}).`
    : "Not ranked by known-exploited or EPSS data.";
}

export function ExploitMarks({ kev, epss }: { kev?: boolean; epss?: number }) {
  if (!kev && epss === undefined) return null;
  return (
    <>
      {kev && <div><span className="badge kev" title="On CISA's Known Exploited Vulnerabilities list">known exploited</span></div>}
      {epss !== undefined && <div className="muted" title="EPSS: estimated chance of exploitation in the next 30 days">EPSS {epssPct(epss)}</div>}
    </>
  );
}

export function DecisionNote({ d, compact = false }: { d: Decision; compact?: boolean }) {
  const reason = compact && d.reason.length > 180 ? `${d.reason.slice(0, 180)}…` : d.reason;
  return (
    <div className="decision">
      <span className={`badge d-${d.kind}`}>{d.kind === "false_positive" ? "false positive" : "accepted"}</span>
      <div className="muted">by {d.by}, {d.expires ? `until ${d.expires.slice(0, 10)}` : "no expiry"}</div>
      {reason && <div>{reason}</div>}
    </div>
  );
}

const TITLES = { overview: "Coverage", findings: "Findings", dependencies: "Dependencies" };

/** Frame of a page about one run. A page about something inside the run brings its own title. */
export function RunPage({ run, tab, titled = false, children }: { run: Run; tab: keyof typeof TITLES; titled?: boolean; children: ReactNode }) {
  return (
    <Shell run={run} tab={tab}>
      {!titled && (
        <>
          <h1>{TITLES[tab]}</h1>
          <p className="lead">Run {run.id} of {targetName(run.target)}</p>
          <p className="meta"><span className="mono">{run.target}</span>, {run.startedAt}, plan <span className="mono">{run.plan.hash}</span>. {intelLine(run)}</p>
        </>
      )}
      {(incomplete(run.tools) || run.plan.uncovered.length > 0) && (
        <p className="notice">
          Coverage is incomplete: an absence of findings does not mean the target is clean. <a href={`/runs/${run.id}#coverage`}>See what did not run</a>
        </p>
      )}
      {children}
    </Shell>
  );
}

export const CodeBlock = ({ label, action, children }: { label: string; action?: ReactNode; children: ReactNode }) => (
  <div className="code"><div className="code-head"><span>{label}</span>{action}</div><pre>{children}</pre></div>
);

export function Pager({ page, total, size, href }: { page: number; total: number; size: number; href: (page: number) => string }) {
  const pages = Math.max(1, Math.ceil(total / size));
  const link = (to: number, label: ReactNode) => (to >= 1 && to <= pages && to !== page ? <a href={href(to)}>{label}</a> : <span className="muted">{label}</span>);
  return (
    <nav className="pager" aria-label="Pages">
      {link(1, "First")}
      {link(page - 1, "Previous")}
      <span>Page {page} of {pages}</span>
      {link(page + 1, "Next")}
      {link(pages, "Last")}
    </nav>
  );
}
