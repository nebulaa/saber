/** Turns a run's findings into units of work: one entry per thing a person would do, not per scanner hit. */
import { compareVersions, groupDependencies } from "../../../packages/core/group.ts";
import type { Run } from "../../../packages/core/store.ts";
import { SCOPE_NOTES, SEVERITIES, type Finding, type Severity } from "../../../packages/core/types.ts";
import type { Assessed } from "./db.ts";

export type Kind = "credentials" | "dependencies" | "code" | "config" | "licences";

export interface Action {
  /** Fingerprint of the first place, so links survive a reload. */
  id: string;
  kind: Kind;
  title: string;
  /** What to do, in a sentence or two. */
  step: string;
  severity: Severity;
  kev: boolean;
  epss?: number;
  isNew: boolean;
  places: Assessed[];
  /** What the scanner reported, when it adds something to the title. */
  detail?: string;
  /** A command that attempts the fix. Absent when only a person can do it. */
  command?: string;
  /** Set when the command takes only some of the places. */
  covers?: number;
  /** Advisories the suggested upgrade does not clear, by rule id. */
  unfixed?: string[];
}

export interface Work {
  actions: Action[];
  total: number;
  /** Why the other findings are not in the list. */
  hidden: { reason: string; count: number }[];
}

type Guide = [title: string, step: string];

const RULES: [RegExp, Guide][] = [
  [/^zizmor\/unpinned-uses/, ["Pin GitHub Actions to a commit", "A tag can be moved to different code. Use the full commit hash and keep the tag as a comment."]],
  [/^zizmor\/template-injection/, ["Stop expanding untrusted text in workflow scripts", "Pass the value through an environment variable and quote it in the script."]],
  [/^zizmor\/dangerous-triggers/, ["Replace the privileged workflow trigger", "Use pull_request where you can. If you need secrets, never check out or run the contributor's code in that job."]],
  [/^zizmor\/excessive-permissions/, ["Limit workflow token permissions", "Add a permissions block that starts from read-only and grants each job only what it needs."]],
  [/^zizmor\/cache-poisoning/, ["Turn off caching in release workflows", "A poisoned cache can end up in a published artifact. Build releases without a shared cache."]],
  [/^zizmor\/artipacked/, ["Stop persisting the checkout token", "Set persist-credentials: false on actions/checkout."]],
  [/^CKV_DOCKER_3$/, ["Run the container as a non-root user", "Create a user in the Dockerfile and switch to it with USER before the entrypoint."]],
  [/^B201$|flask_rule-app-debug/, ["Turn off Flask debug mode", "The debugger runs arbitrary code. Read the setting from the environment and default it to off."]],
];

const WEAKNESSES: Record<string, Guide> = {
  "CWE-20": ["Validate untrusted input before parsing it", "Check type, size and format first, and use a parser hardened for untrusted data."],
  "CWE-22": ["Keep file paths inside their directory", "Resolve the path, then confirm it is still under the directory you expect before opening it."],
  "CWE-78": ["Keep untrusted input out of shell commands", "Call the program with a list of arguments and no shell."],
  "CWE-79": ["Check HTML that is rendered unescaped", "Render it as text, or sanitise it first. If the content is a fixed string you control, mark it as a false positive."],
  "CWE-89": ["Use parameters in SQL queries", "Pass values as bind parameters instead of building the statement from strings."],
  "CWE-90": ["Escape values in LDAP queries", "Encode the value for LDAP filters before it reaches the query."],
  "CWE-94": ["Stop running code built from data", "Replace dynamic evaluation with a parser or a fixed set of allowed operations."],
  "CWE-95": ["Stop running code built from data", "Replace dynamic evaluation with a parser or a fixed set of allowed operations."],
  "CWE-185": ["Check patterns built from variables", "Escape the value or use a fixed pattern, so a crafted input cannot stall the matcher."],
  "CWE-259": ["Move hardcoded passwords out of the code", "Rotate the password, then load it from the environment or a secret store."],
  "CWE-326": ["Replace weak encryption", "Use an authenticated cipher such as AES-256-GCM."],
  "CWE-327": ["Replace weak cryptography", "Use SHA-256 or better for hashing and AES-GCM for encryption."],
  "CWE-328": ["Hash passwords with a slow algorithm", "Use Argon2id, scrypt or bcrypt."],
  "CWE-330": ["Use a secure random generator for secrets", "Use the platform's cryptographic generator for tokens, keys and identifiers."],
  "CWE-338": ["Use a secure random generator for secrets", "Use the platform's cryptographic generator for tokens, keys and identifiers."],
  "CWE-502": ["Stop deserialising untrusted data", "Use a data-only format such as JSON, or the library's safe loader."],
  "CWE-601": ["Restrict where redirects can go", "Allow only relative paths or a fixed list of hosts."],
  "CWE-611": ["Turn off external entities in XML parsing", "Disable DTDs and external entities on the parser, or use a hardened one."],
  "CWE-614": ["Mark cookies as Secure", "Set Secure, HttpOnly and SameSite on cookies that carry a session."],
  "CWE-918": ["Restrict the URLs your server fetches", "Allow only known hosts and schemes, and block private addresses."],
  "CWE-943": ["Stop request data reaching query operators", "Cast values to the type you expect before they reach the database query."],
};

const KIND: Partial<Record<Finding["category"], Kind>> = { secret: "credentials", dependency: "dependencies", license: "licences", ci: "config", iac: "config", dockerfile: "config", cloud: "config" };
const FIXABLE = ["sast", "ci", "iac", "dockerfile"];
export const MAX_IDS = 12;

const rank = (s: Severity) => SEVERITIES.indexOf(s);
const malicious = (f: Finding) => f.ruleId.startsWith("MAL-");
const sentence = (s: string) => {
  const first = /^[\s\S]*?[.!?](?=\s|$)/.exec(s)?.[0] ?? s;
  const text = first.replace(/\s+/g, " ").trim().replace(/\.$/, "");
  return text.length > 120 ? `${text.slice(0, 119)}…` : text;
};
const words = (rule: string) => rule.split(/[./]/).at(-1)!.replace(/[-_]+/g, " ").replace(/\b(api|aws|gcp|jwt|rsa|ssh|uri|url)\b/gi, (w) => w.toUpperCase());

function hiddenBecause(f: Assessed): string | undefined {
  if (f.decision) return "accepted or marked false positive";
  if (f.verdict === "false_positive") return "judged false positive by the model";
  // The same exception the gate makes: these count wherever they are and however they are ranked.
  if (f.kev || malicious(f)) return;
  if (f.category === "suppression") return "scanner suppressions";
  if (f.context) return f.context;
  if (rank(f.severity) > rank("medium")) return "low severity";
}

function describe(f: Assessed): { key: string; guide: Guide; guided: boolean } {
  if (f.category === "license") return { key: `license|${f.ruleId}`, guided: true, guide: [`Review packages under ${f.ruleId}`, "Check that the licence terms suit how you ship. Replace the package, or record why it is acceptable."] };
  if (f.category === "secret") return { key: `secret|${f.ruleId}`, guided: true, guide: [`Rotate the exposed credential: ${words(f.ruleId)}`, "Revoke it with the provider first, then remove it from the code. Deleting the line is not enough if it was ever committed. If it is a dummy value, mark it as a false positive."] };
  const guide = RULES.find(([re]) => re.test(f.ruleId))?.[1] ?? (f.category === "sast" && !f.tools.includes("ai-review") ? WEAKNESSES[f.cwe ?? ""] : undefined);
  if (guide) return { key: `${f.category}|${guide[0]}`, guide, guided: true };
  return { key: `${f.category}|${f.ruleId}|${f.title}`, guided: false, guide: [sentence(f.title) || f.ruleId, "Open the finding for the evidence, then fix it or record why it is acceptable."] };
}

/** What this run cannot vouch for. An empty list of actions means little unless all of these are empty. */
export function coverage(run: Pick<Run, "tools" | "plan">) {
  const scope: string[] = Object.values(SCOPE_NOTES);
  return {
    ran: run.tools.some((t) => t.status === "ran" || t.status === "partial"),
    unfinished: run.tools.filter((t) => ["failed", "partial", "skipped"].includes(t.status)).length,
    gaps: run.plan.uncovered.filter((u) => !scope.includes(u)),
  };
}

export function toWork(findings: Assessed[], runId: number, target: string): Work {
  const reasons = new Map<string, number>();
  const live: Assessed[] = [];
  for (const f of findings) {
    const why = hiddenBecause(f);
    if (why) reasons.set(why, (reasons.get(why) ?? 0) + 1);
    else live.push(f);
  }

  // `saber fix` works on scanned directories only, and only our own ids may reach a command people paste.
  const safe = (places: Assessed[]) => places.map((p) => p.fingerprint).filter((id) => /^[0-9a-f]{8,64}$/.test(id));
  const command = (places: Assessed[]) => {
    const ids = safe(places).slice(0, MAX_IDS);
    return target.startsWith("/") && ids.length ? `saber fix --run ${runId} ${ids.join(" ")}` : undefined;
  };
  const build = (places: Assessed[], a: Pick<Action, "kind" | "title" | "step" | "detail" | "command" | "covers" | "unfixed">): Action => ({
    ...a,
    id: places[0].fingerprint,
    severity: places.reduce<Severity>((s, p) => (rank(p.severity) < rank(s) ? p.severity : s), "info"),
    kev: places.some((p) => p.kev),
    epss: places.reduce<number | undefined>((m, p) => (p.epss === undefined ? m : Math.max(m ?? 0, p.epss)), undefined),
    isNew: places.every((p) => p.isNew),
    places,
  });

  const actions: Action[] = [];
  const dependencies = live.filter((f) => f.category === "dependency" && f.package);
  // Advisories hidden for being minor still decide which version clears the package.
  const undecided = findings.filter((f) => f.category === "dependency" && !f.decision);
  for (const g of groupDependencies(undecided)) {
    const same = (f: Assessed) => f.path === g.path && f.package?.name === g.name && f.package.version === g.version;
    const places = dependencies.filter(same);
    if (!places.length) continue;
    const name = `${g.name} ${g.version}`;
    if (places.some(malicious)) {
      actions.push(build(places, { kind: "dependencies", title: `Remove ${name}: known malicious`, step: "Uninstall it, then rotate any credential the machine that installed it could read." }));
      continue;
    }
    // Never offer an "upgrade" that is not above what is installed.
    const newer = (version?: string) => !!version && compareVersions(version, g.version) > 0;
    const to = newer(g.fixed) ? g.fixed : undefined;
    const left = to ? undecided.filter((f) => same(f) && !newer(f.package?.fixed)) : [];
    const unfixed = [...new Set(left.map((f) => f.ruleId))];
    const listed = `${unfixed.slice(0, 5).join(", ")}${unfixed.length > 5 ? ` and ${unfixed.length - 5} more` : ""}`;
    // Said in the title when one of the advisories that put this action on the list stays.
    const remain = new Set(places.filter((p) => unfixed.includes(p.ruleId)).map((p) => p.ruleId));
    const except = remain.size === 0 ? "" : remain.size === 1 ? `, but ${[...remain][0]} stays` : `, but ${remain.size} advisories stay`;
    actions.push(build(places, {
      kind: "dependencies",
      title: to ? `Upgrade ${g.name} to ${to}${except}` : g.fixed ? `Check ${name}: no newer fixed version listed` : `Replace ${name}: no fix released`,
      step: !to
        ? g.fixed ? `The listed fix, ${g.fixed}, is not above the version you have. Read the advisories to find a safe version.` : "No fixed version is listed. Move to another package, or accept the risk with an expiry date."
        : unfixed.length
          ? `You have ${g.version}. ${to} or later does not clear ${listed}: no newer fixed version is listed. Replace the package, or accept that risk with an expiry date.`
          : `You have ${g.version}. ${to} or later clears every advisory listed for it.`,
      command: to && /(^|\/)requirements[^/]*\.txt$/.test(g.path) ? command(places.filter((p) => newer(p.package?.fixed)).slice(0, 1)) : undefined,
      unfixed: unfixed.length ? unfixed : undefined,
    }));
  }

  const groups = new Map<string, { places: Assessed[]; guide: Guide; guided: boolean }>();
  for (const f of live) {
    if (f.category === "dependency" && f.package) continue;
    const { key, guide, guided } = describe(f);
    const group = groups.get(key);
    if (group) group.places.push(f);
    else groups.set(key, { places: [f], guide, guided });
  }
  for (const { places, guide: [title, step], guided } of groups.values()) {
    const [first] = places;
    const fixable = FIXABLE.includes(first.category) ? places.filter((p) => p.line !== undefined) : [];
    const offered = command(fixable);
    const covers = Math.min(safe(fixable).length, MAX_IDS);
    actions.push(build(places, {
      kind: KIND[first.category] ?? "code", title, step,
      detail: first.category !== "secret" && first.category !== "license" && (guided || sentence(first.title) !== first.title.replace(/\.$/, "")) ? first.title : undefined,
      command: offered,
      covers: offered && covers < places.length ? covers : undefined,
    }));
  }

  actions.sort((a, b) =>
    Number(b.kev) - Number(a.kev) || Number(b.places.some(malicious)) - Number(a.places.some(malicious)) ||
    rank(a.severity) - rank(b.severity) || (b.epss ?? 0) - (a.epss ?? 0) || b.places.length - a.places.length);
  return { actions, total: findings.length, hidden: [...reasons].map(([reason, count]) => ({ reason, count })).sort((a, b) => b.count - a.count) };
}
