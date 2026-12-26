import { notFound } from "next/navigation";
import type { ReactNode } from "react";
import type { Run } from "../../../packages/core/store.ts";
import type { Severity, ToolRun } from "../../../packages/core/types.ts";
import { run } from "./db.ts";

export type Query = Promise<Record<string, string | string[] | undefined>>;

export const one = (v: string | string[] | undefined) => (typeof v === "string" ? v.slice(0, 200) : "");
export const pageNumber = (v: string | string[] | undefined) => Math.max(1, Math.min(1e6, Math.trunc(Number(one(v))) || 1));

export const incomplete = (tools: ToolRun[]) => tools.some((t) => ["failed", "partial", "skipped"].includes(t.status));

export async function loadRun(params: Promise<{ id: string }>): Promise<Run> {
  return run((await params).id) ?? notFound();
}

export const Sev = ({ s }: { s: Severity }) => <span className={`badge sev-${s}`}>{s}</span>;
export const VerdictBadge = ({ v }: { v?: string }) => (v ? <span className={`badge v-${v}`}>{v.replaceAll("_", " ")}</span> : <span className="muted">not triaged</span>);

export function RunHeader({ run, tab }: { run: Run; tab: "overview" | "findings" | "dependencies" }) {
  const base = `/runs/${run.id}`;
  const tabs = { overview: base, findings: `${base}/findings`, dependencies: `${base}/dependencies` };
  return (
    <>
      <h1>Run {run.id}</h1>
      <p className="muted wrap">{run.target} · {run.startedAt} · plan {run.plan.hash}</p>
      <nav className="tabs">
        {Object.entries(tabs).map(([name, href]) => (
          <a key={name} href={href} aria-current={name === tab ? "page" : undefined}>{name}</a>
        ))}
      </nav>
      {(incomplete(run.tools) || run.plan.uncovered.length > 0) && (
        <p className="warn">
          Coverage is incomplete: an absence of findings does not mean the target is clean. <a href={`${base}#coverage`}>See what did not run.</a>
        </p>
      )}
    </>
  );
}

export function Pager({ page, total, size, href }: { page: number; total: number; size: number; href: (page: number) => string }) {
  const pages = Math.max(1, Math.ceil(total / size));
  const link = (to: number, label: ReactNode) => (to >= 1 && to <= pages && to !== page ? <a href={href(to)}>{label}</a> : <span className="muted">{label}</span>);
  return (
    <nav className="pager">
      {link(1, "« first")}
      {link(page - 1, "‹ previous")}
      <span>page {page} of {pages}</span>
      {link(page + 1, "next ›")}
      {link(pages, "last »")}
    </nav>
  );
}
