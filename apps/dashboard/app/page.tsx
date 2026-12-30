import { basename } from "node:path";
import { toWork } from "../lib/actions.ts";
import { assessed, latestRun } from "../lib/db.ts";
import { Shell } from "../lib/shell.tsx";
import { one, type Query } from "../lib/ui.tsx";
import { Command } from "./_home/parts.tsx";
import { Lanes } from "./_home/lanes.tsx";
import "./_home/home.css";

/** Directories whose scans belong on this page, nearest first. Set by `saber dashboard`. */
function scope(): string[] {
  try {
    const dirs = JSON.parse(process.env.SABER_DASHBOARD_SCOPE ?? "[]");
    return Array.isArray(dirs) ? dirs.filter((d) => typeof d === "string") : [];
  } catch {
    return [];
  }
}

export default async function Home({ searchParams }: { searchParams: Query }) {
  const dirs = scope();
  const run = latestRun(dirs);
  if (!run)
    return (
      <Shell tab="fix">
        <div className="empty">
          <h1>{dirs[0] ? `${basename(dirs[0]) || dirs[0]} has not been scanned` : "No repository selected"}</h1>
          <p>Scan it, then reload this page.</p>
          <Command text="saber scan ." />
          <p><a href="/runs">See scans of other targets</a></p>
        </div>
      </Shell>
    );
  return (
    <Shell run={run} tab="fix">
      <Lanes run={run} name={basename(run.target)} work={toWork(assessed(run.id), run.id, run.target)} item={one((await searchParams).item)} />
    </Shell>
  );
}
