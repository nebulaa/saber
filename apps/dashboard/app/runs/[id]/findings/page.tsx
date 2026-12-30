import { SEVERITIES } from "../../../../../../packages/core/types.ts";
import { categories, findings, PAGE_SIZE, VERDICTS } from "../../../../lib/db.ts";
import { DecisionNote, ExploitMarks, loadRun, one, pageNumber, Pager, RunHeader, Sev, VerdictBadge, type Query } from "../../../../lib/ui.tsx";

function Select({ name, value, all, options }: { name: string; value: string; all: string; options: string[] }) {
  return (
    <select name={name} defaultValue={value} aria-label={name}>
      <option value="">{all}</option>
      {options.map((o) => <option key={o} value={o}>{o === "none" ? "not triaged" : o.replaceAll("_", " ")}</option>)}
    </select>
  );
}

export default async function Findings({ params, searchParams }: { params: Promise<{ id: string }>; searchParams: Query }) {
  const run = await loadRun(params);
  const query = await searchParams;
  const filter = {
    severity: one(query.severity),
    category: one(query.category),
    verdict: one(query.verdict),
    q: one(query.q),
    page: pageNumber(query.page),
  };
  const { rows, total, page } = findings(run.id, filter);
  const base = `/runs/${run.id}/findings`;
  const href = (p: number) => `${base}?${new URLSearchParams({ ...filter, page: String(p) })}`;
  return (
    <>
      <RunHeader run={run} tab="findings" />
      <form className="filter" action={base} method="get">
        <input type="search" name="q" defaultValue={filter.q} placeholder="Title, path, rule, CWE, package or fingerprint" aria-label="search" />
        <Select name="severity" value={filter.severity} all="Any severity" options={SEVERITIES} />
        <Select name="category" value={filter.category} all="Any category" options={categories(run.id)} />
        <Select name="verdict" value={filter.verdict} all="Any verdict" options={VERDICTS} />
        <button className="pill primary" type="submit">Filter</button>
        <a className="pill" href={base}>Clear</a>
      </form>
      <p className="muted">{total} finding(s), known-exploited first</p>
      <div className="scroll">
        <table>
          <thead><tr><th>Severity</th><th>Finding</th><th>Location</th><th>Category</th><th>Decision</th><th>Verdict</th></tr></thead>
          <tbody>
            {rows.map((f) => (
              <tr key={f.fingerprint}>
                <td>
                  <Sev s={f.severity} />
                  <ExploitMarks kev={f.kev} epss={f.epss} />
                </td>
                <td className="title">
                  <a href={`${base}/${encodeURIComponent(f.fingerprint)}`}>{f.title.slice(0, 200) || f.ruleId}</a>
                  <div className="muted"><span className="mono">{f.ruleId}</span> from {f.tools.join(" and ")}</div>
                </td>
                <td className="path"><span className="mono">{f.path}{f.line ? `:${f.line}` : ""}</span>{f.context && <div className="muted">{f.context}</div>}</td>
                <td className="whole">{f.category}</td>
                <td>{f.decision ? <DecisionNote d={f.decision} compact /> : <span className="muted">—</span>}</td>
                <td className="whole"><VerdictBadge v={f.verdict} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <Pager page={page} total={total} size={PAGE_SIZE} href={href} />
    </>
  );
}
