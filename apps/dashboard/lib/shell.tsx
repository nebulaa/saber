import type { ReactNode } from "react";
import type { Run } from "../../../packages/core/store.ts";
import logo from "../../../assets/logo.svg";

export type Tab = "fix" | "targets" | "overview" | "findings" | "dependencies";
type Shown = Pick<Run, "id" | "target">;

export const targetName = (target: string) => target.split("/").at(-1) || target;

function Nav({ run, tab }: { run?: Shown; tab?: Tab }) {
  const link = (to: Tab, href: string, label: string) => <a href={href} aria-current={to === tab ? "page" : undefined}>{label}</a>;
  const base = `/runs/${run?.id}`;
  return (
    <nav className="nav" aria-label="Dashboard">
      {link("fix", "/", "What to fix")}
      {link("targets", "/runs", "All targets")}
      {run && (
        <>
          <p className="nav-title">Run {run.id} <span>{targetName(run.target)}</span></p>
          {link("overview", base, "Coverage")}
          {link("findings", `${base}/findings`, "Findings")}
          {link("dependencies", `${base}/dependencies`, "Dependencies")}
        </>
      )}
    </nav>
  );
}

/** Top bar and navigation around every page. Also used by the client error page, so it must not import the database. */
export function Shell({ run, tab, children }: { /** The run being read; without one there is nothing to search. */ run?: Shown; tab?: Tab; children: ReactNode }) {
  return (
    <>
      <header className="top">
        <a className="brand" href="/"><img src={logo.src} alt="" width={26} height={26} />Saber</a>
        {run && tab !== "findings" && (
          <form className="search" action={`/runs/${run.id}/findings`} method="get">
            <input type="search" name="q" placeholder="Search findings" aria-label="Search findings in this run" />
          </form>
        )}
        <details className="menu"><summary>Menu</summary><Nav run={run} tab={tab} /></details>
      </header>
      <div className="frame">
        <aside className="rail"><Nav run={run} tab={tab} /></aside>
        <main>{children}</main>
      </div>
    </>
  );
}
