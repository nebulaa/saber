import type { Run } from "../../../../packages/core/store.ts";
import { SEVERITIES } from "../../../../packages/core/types.ts";
import { runs, type Counts } from "../../lib/db.ts";
import { Shell } from "../../lib/shell.tsx";
import { incomplete, label, one, pageNumber, Pager, type Query } from "../../lib/ui.tsx";

type Listed = Run & { counts: Counts };
const SIZE = 25;

function Table({ rows, extra }: { rows: Listed[]; extra?: (r: Listed) => number }) {
  return (
    <div className="scroll">
      <table>
        <thead>
          <tr>
            <th>Run</th><th>Target</th><th>Started (UTC)</th>
            {SEVERITIES.map((s) => <th key={s} className="num">{label(s)}</th>)}
            <th>Coverage</th>
            {extra && <th className="num">Runs</th>}
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.id}>
              <td className="whole"><a href={`/runs/${r.id}`}>#{r.id}</a></td>
              <td className="mono path">{r.target}</td>
              <td className="whole" title={r.startedAt}>{r.startedAt.slice(0, 16).replace("T", " ")}</td>
              {SEVERITIES.map((s) => <td key={s} className={`num ${r.counts[s] ? `sev-${s}` : "muted"}`}>{r.counts[s]}</td>)}
              <td className="whole">{incomplete(r.tools) ? <span className="s-partial">incomplete</span> : r.plan.uncovered.length ? <span className="s-partial">gaps</span> : <span className="muted">tools ran</span>}</td>
              {extra && <td className="num">{extra(r)}</td>}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default async function Home({ searchParams }: { searchParams: Query }) {
  const all = runs();
  if (!all.length) return <Shell tab="targets"><h1>No scans yet</h1><p className="lead">Run <code>saber scan ./dir</code>, then reload.</p></Shell>;
  const latest = new Map<string, Listed>();
  const count = new Map<string, number>();
  for (const r of all) {
    if (!latest.has(r.target)) latest.set(r.target, r);
    count.set(r.target, (count.get(r.target) ?? 0) + 1);
  }
  const page = Math.min(pageNumber(one((await searchParams).page)), Math.ceil(all.length / SIZE));
  return (
    <Shell tab="targets">
      <h1>All targets</h1>
      <p className="lead">Latest run of each target.</p>
      <Table rows={[...latest.values()]} extra={(r) => count.get(r.target)!} />
      <h2>All runs</h2>
      <Table rows={all.slice((page - 1) * SIZE, page * SIZE)} />
      <Pager page={page} total={all.length} size={SIZE} href={(p) => `/runs?page=${p}`} />
    </Shell>
  );
}
