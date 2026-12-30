import { SEVERITIES, type Severity, type ToolStatus } from "../../../../../packages/core/types.ts";
import { summary } from "../../../lib/db.ts";
import { label, loadRun, RunHeader } from "../../../lib/ui.tsx";

const ORDER: (ToolStatus | "not-covered")[] = ["failed", "partial", "skipped", "not-covered", "ran", "not-applicable"];

export default async function Overview({ params }: { params: Promise<{ id: string }> }) {
  const run = await loadRun(params);
  const counts = summary(run.id);
  const domains = [...new Set([...counts.map((c) => c.domain), ...run.tools.map((t) => t.domain)])].sort();
  const sum = (domain?: string, severity?: Severity) =>
    counts.filter((c) => (!domain || c.domain === domain) && (!severity || c.severity === severity)).reduce((n, c) => n + c.n, 0);

  const coverage = [
    ...run.tools.map((t) => ({ status: t.status, tool: t.tool, domain: t.domain as string, detail: t.status === "ran" ? `${t.findings} result(s)` : (t.detail ?? "") })),
    ...run.plan.steps
      .filter((s) => s.action !== "run" && !run.tools.some((t) => t.tool === s.tool))
      .map((s) => ({ status: s.action === "skip" ? ("skipped" as const) : ("not-applicable" as const), tool: s.tool, domain: s.domain as string, detail: s.reason ?? "" })),
    ...run.plan.uncovered.map((u) => ({ status: "not-covered" as const, tool: "—", domain: "—", detail: u })),
  ].sort((a, b) => ORDER.indexOf(a.status) - ORDER.indexOf(b.status));
  const gaps = coverage.filter((c) => !["ran", "not-applicable"].includes(c.status)).length;

  return (
    <>
      <RunHeader run={run} tab="overview" />
      <h2 id="coverage">Coverage: {gaps ? `${gaps} gap(s)` : "no failures or skips recorded"}</h2>
      <div className="scroll">
        <table>
          <thead><tr><th>Status</th><th>Tool</th><th>Domain</th><th>Detail</th></tr></thead>
          <tbody>
            {coverage.map((c, i) => (
              <tr key={i}>
                <td className="whole"><span className={`badge s-${c.status}`}>{c.status.replace("-", " ")}</span></td>
                <td className="mono whole">{c.tool}</td>
                <td className="whole">{c.domain}</td>
                <td>{c.detail}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <h2>Findings by domain and severity</h2>
      <div className="scroll">
        <table>
          <thead>
            <tr>
              <th>Domain</th>
              {SEVERITIES.map((s) => <th key={s} className="num">{label(s)}</th>)}
              <th className="num">Total</th>
            </tr>
          </thead>
          <tbody>
            {domains.map((d) => (
              <tr key={d}>
                <td>{d}</td>
                {SEVERITIES.map((s) => <td key={s} className={`num ${sum(d, s) ? `sev-${s}` : "muted"}`}>{sum(d, s)}</td>)}
                <td className="num">{sum(d)}</td>
              </tr>
            ))}
            <tr>
              <th>All</th>
              {SEVERITIES.map((s) => <td key={s} className="num"><a href={`/runs/${run.id}/findings?severity=${s}`}>{sum(undefined, s)}</a></td>)}
              <td className="num"><a href={`/runs/${run.id}/findings`}>{sum()}</a></td>
            </tr>
          </tbody>
        </table>
      </div>
    </>
  );
}
