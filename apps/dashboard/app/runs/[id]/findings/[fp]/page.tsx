import { notFound } from "next/navigation";
import { finding } from "../../../../../lib/db.ts";
import { CodeBlock, epssPct, loadRun, RunPage, Sev, VerdictBadge } from "../../../../../lib/ui.tsx";

/** Fields that hold code rather than prose. */
const CODE = new Set(["Location", "Rule", "Package", "Fixed in", "Aliases", "Fingerprint"]);

export default async function Detail({ params }: { params: Promise<{ id: string; fp: string }> }) {
  const run = await loadRun(params);
  const { finding: f, verdicts, decision } = finding(run.id, (await params).fp) ?? notFound();
  const [v, ...older] = verdicts;
  const fields: [string, string | undefined][] = [
    ["Location", `${f.path}${f.line ? `:${f.line}${f.endLine && f.endLine !== f.line ? `-${f.endLine}` : ""}` : ""}`],
    ["Rule", f.ruleId],
    ["Tools", f.tools.join(", ")],
    ["Category", `${f.category} (${f.domain})`],
    ["CWE", f.cwe],
    ["Known exploited", f.kev ? "yes, on the CISA list" : undefined],
    ["EPSS", f.epss !== undefined ? `${epssPct(f.epss)} chance of exploitation in the next 30 days` : undefined],
    ["Package", f.package && `${f.package.name} ${f.package.version} (${f.package.ecosystem})`],
    ["Fixed in", f.package?.fixed],
    ["Aliases", f.aliases?.join(", ")],
    ["Ranked down", f.context],
    ["Fingerprint", f.fingerprint],
  ];
  return (
    <RunPage run={run} tab="findings" titled>
      <div className="finding">
        <div className="tags"><Sev s={f.severity} />{f.kev && <span className="badge kev">known exploited</span>}</div>
        <h1>{f.title}</h1>
        <p className="meta">Run {run.id} of <span className="mono">{run.target}</span>, {run.startedAt}</p>
        <dl>
          {fields.filter(([, value]) => value).map(([name, value]) => (
            <div key={name}><dt>{name}</dt><dd className={CODE.has(name) ? "mono" : undefined}>{value}</dd></div>
          ))}
        </dl>
        <h2>Decision: {decision ? <span className={`badge d-${decision.kind}`}>{decision.kind === "false_positive" ? "false positive" : "accepted"}</span> : <span className="muted">none active</span>}</h2>
        {decision ? (
          <>
            <p className="muted">By {decision.by}{decision.expires ? `, until ${decision.expires.slice(0, 10)}` : ", no expiry"}. Recorded {decision.at}. This is not a fix.</p>
            <p className="prose">{decision.reason || "No reason given."}</p>
          </>
        ) : <p className="muted">No active decision.</p>}
        <h2>Verdict: <VerdictBadge v={v?.verdict} /></h2>
        {v ? (
          <>
            <p className="muted">A model opinion from {v.model} at {v.at}. Check it before acting.</p>
            {v.override && <p className="notice">Saber overrode the model: {v.override}</p>}
            <h2>Reasoning</h2>
            <p className="prose">{v.reasoning || "No reasoning given."}</p>
            <h2>Evidence</h2>
            {v.evidence.length ? v.evidence.map((e, i) => (
              <CodeBlock key={i} label={`${e.file}:${e.line}`}>{e.quote}</CodeBlock>
            )) : <p className="muted">No lines cited.</p>}
            {v.unresolved_symbols.length > 0 && <p>Unresolved symbols: <code>{v.unresolved_symbols.join(", ")}</code></p>}
            {older.length > 0 && <p className="muted">Earlier verdicts in this run: {older.map((o) => `${o.verdict} (${o.at})`).join(", ")}</p>}
          </>
        ) : <p className="muted">Run <code>saber triage --run {run.id}</code> to have the model judge it.</p>}
      </div>
    </RunPage>
  );
}
