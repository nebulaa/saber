import type { Run } from "../../../../packages/core/store.ts";
import type { Action, Work } from "../../lib/actions.ts";
import { epssPct, incomplete } from "../../lib/ui.tsx";
import { Copy } from "./copy.tsx";

export const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString("en")} ${n === 1 ? one : many}`;

export function ago(iso: string): string {
  const minutes = Math.round((Date.now() - Date.parse(iso)) / 60_000);
  if (!Number.isFinite(minutes)) return "at an unknown time";
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes} min ago`;
  if (minutes < 60 * 36) return `${plural(Math.round(minutes / 60), "hour")} ago`;
  return `${plural(Math.round(minutes / 1440), "day")} ago`;
}

export const urgent = (a: Action) => a.kev || a.severity === "critical" || a.severity === "high" || a.title.endsWith("known malicious");

export const spot = (p: Action["places"][number]) => `${p.path}${p.line ? `:${p.line}` : ""}`;
export const unit = (a: Action) => (a.kind === "dependencies" ? plural(a.places.length, "advisory", "advisories") : plural(a.places.length, "place"));
export const where = (a: Action) => (a.kind === "dependencies" ? `${a.places[0].path}, ${unit(a)}` : a.places.length === 1 ? spot(a.places[0]) : unit(a));

export const Dot = ({ a }: { a: Action }) => <span className={`dot dot-${a.severity}`} aria-hidden="true" />;

export function Tags({ a }: { a: Action }) {
  return (
    <span className="tags">
      <span className={`sev-${a.severity}`}>{a.severity}</span>
      {a.kev && <span className="kev">known exploited</span>}
      {a.epss !== undefined && a.epss >= 0.01 && <span title="EPSS: estimated chance of exploitation in the next 30 days">{epssPct(a.epss)} exploit chance</span>}
      {a.isNew && <span>new in this scan</span>}
    </span>
  );
}

export const Command = ({ text }: { text: string }) => <div className="command"><code>{text}</code><Copy text={text} /></div>;

export function Fix({ a }: { a: Action }) {
  if (!a.command) return null;
  return (
    <div className="fix">
      <Command text={a.command} />
      <p className="fine">Proposes a fix on a separate branch and rescans it. Code fixes send the affected file to the model.</p>
    </div>
  );
}

export function Places({ a, run, max = 8 }: { a: Action; run: Run; max?: number }) {
  const base = `/runs/${run.id}/findings`;
  const rest = a.places.length - max;
  return (
    <ul className="places">
      {a.places.slice(0, max).map((p) => (
        <li key={p.fingerprint}>
          <a href={`${base}/${encodeURIComponent(p.fingerprint)}`}>{a.kind === "dependencies" ? p.ruleId : spot(p)}</a>
          {a.kind === "dependencies" && <span>{p.title.replace(/^\S+ \S+: /, "")}</span>}
        </li>
      ))}
      {rest > 0 && <li className="more"><details><summary>{rest} more</summary><Places a={{ ...a, places: a.places.slice(max) }} run={run} max={Infinity} /></details></li>}
    </ul>
  );
}

/** Never let an empty list read as a clean bill of health. */
export function Coverage({ run }: { run: Run }) {
  if (!incomplete(run.tools)) return null;
  const n = run.tools.filter((t) => ["failed", "partial", "skipped"].includes(t.status)).length;
  return <p className="gap">{plural(n, "check")} did not finish, so this list may be missing something. <a href={`/runs/${run.id}#coverage`}>See which</a></p>;
}

export function Hidden({ run, work }: { run: Run; work: Work }) {
  const n = work.hidden.reduce((sum, h) => sum + h.count, 0);
  return (
    <footer className="hidden-note">
      {n > 0 && (
        <details>
          <summary>{plural(n, "finding")} left out</summary>
          <ul>{work.hidden.map((h) => <li key={h.reason}><b>{h.count.toLocaleString("en")}</b> {h.reason}</li>)}</ul>
        </details>
      )}
      <a href={`/runs/${run.id}/findings`}>All findings</a>
      <a href={`/runs/${run.id}`}>What was checked</a>
    </footer>
  );
}

export function Nothing({ run, work }: { run: Run; work: Work }) {
  return (
    <div className="empty">
      <h1>{incomplete(run.tools) ? "Nothing to fix in what was checked" : "Nothing needs fixing"}</h1>
      <p>Scanned {ago(run.startedAt)}.</p>
      <Coverage run={run} />
      <Hidden run={run} work={work} />
    </div>
  );
}
