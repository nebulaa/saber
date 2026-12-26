import { groupDependencies } from "../../../../../../packages/core/group.ts";
import { dependencies, PAGE_SIZE } from "../../../../lib/db.ts";
import { loadRun, pageNumber, Pager, RunHeader, Sev, type Query } from "../../../../lib/ui.tsx";

export default async function Dependencies({ params, searchParams }: { params: Promise<{ id: string }>; searchParams: Query }) {
  const run = await loadRun(params);
  const groups = groupDependencies(dependencies(run.id));
  const page = Math.min(pageNumber((await searchParams).page), Math.max(1, Math.ceil(groups.length / PAGE_SIZE)));
  const advisories = groups.reduce((n, g) => n + g.count, 0);
  return (
    <>
      <RunHeader run={run} tab="dependencies" />
      <p className="muted">{advisories} advisories in {groups.length} package(s)</p>
      <div className="scroll">
        <table>
          <thead><tr><th>Worst</th><th>Package</th><th>Manifest</th><th className="num">Advisories</th><th>Example</th><th>Upgrade to</th></tr></thead>
          <tbody>
            {groups.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE).map((g) => (
              <tr key={`${g.path}|${g.name}|${g.version}`}>
                <td><Sev s={g.severity} /></td>
                <td>
                  <a href={`/runs/${run.id}/findings?${new URLSearchParams({ category: "dependency", q: g.name })}`}>{g.name}</a> {g.version}
                  <div className="muted">{g.ecosystem}</div>
                </td>
                <td>{g.path}{g.context && <div className="muted">{g.context}</div>}</td>
                <td className="num">{g.count}</td>
                <td>{g.example}</td>
                <td>{g.fixed ? `${g.fixed} or later` : <span className="muted">no fix listed</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <Pager page={page} total={groups.length} size={PAGE_SIZE} href={(p) => `/runs/${run.id}/dependencies?page=${p}`} />
    </>
  );
}
