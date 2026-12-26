# Saber research 04: AI security testing, pentest agents, AI code review, agent integration, LLM triage

Verified 2026-12-26. "Push" and "release" dates come from the GitHub API that day. Flags come from READMEs or official docs, or from local `--help` where noted. **Nothing here was executed against a target.** "Unverified" means I did not confirm it from a primary source.

## 0. Recommended defaults

| Saber capability | Default | Optional | Do not integrate |
|---|---|---|---|
| LLM model/app scanning | garak | promptfoo redteam (app/agent/RAG), PyRIT (multi-turn) | |
| MCP server scanning | cisco mcp-scanner (YARA / static, offline first) | AI-Infra-Guard `aig-mcp-scan` | snyk agent-scan as default (needs account, runs MCP servers) |
| Skill scanning | SkillSpector `--no-llm` | cisco skill-scanner `--use-llm` | |
| Autonomous pentest | Strix (scoped, budgeted) | Shannon (white-box web/API, AGPL), PentAGI (long-running, via API) | ARTEX, CAI (archived), HexStrike (see 2) |
| AI code review | Saber's own review prompt on the user's agent CLI, seeded by SAST | claude-code-security-review, codex-security, Metis | |
| Distribution | CLI with JSON output, plus `SKILL.md` | thin MCP server over the same core | |

Intrusive engines (section 2) should be **off by default** and need an explicit scope file and confirmation.

## 1. LLM / agent / MCP / skill security testing

| Tool | Repo | License | Status | Headless use and output | Safety notes |
|---|---|---|---|---|---|
| garak | github.com/NVIDIA/garak | Apache-2.0 | Active, v0.18.0 (2026-12-04) | `garak --target_type rest\|openai\|ollama --target_name X --spec probes.encoding --report_prefix P`; JSONL report plus `garak.log` | Runs all active probes by default, so restrict with `--spec`. Cost and rate limits. Exit-code semantics unverified, so gate on the report |
| PyRIT | github.com/microsoft/PyRIT (Azure/PyRIT is archived) | MIT | Active, v1.2.1 (2026-11-18) | `pyrit_scan run <scenario> --target <name> ...`; needs a backend server (`start-server`, `--start-server`, `--server-url`) | Framework-heavy. Result export format for automation unverified |
| promptfoo | github.com/promptfoo/promptfoo | MIT; the README says it is now part of OpenAI | Active, pushed 2026-12-25 | `promptfoo redteam run` with `promptfooconfig.yaml`; `redteam generate`, `redteam report`. `-o` supports json/jsonl/yaml/html/junit. Exit 100 on failed tests for `eval` (redteam behavior unverified) | Uses hosted remote generation for some plugins. `PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION=true` disables it (lower quality, some plugins yield no tests, so add `--strict`). Docs say this is **not** an egress firewall. Telemetry is separate |
| DeepTeam | github.com/confident-ai/deepteam | Apache-2.0 | Pushed 2026-12-10, last GitHub release 2025-11 | Python library/CLI | Not evaluated in depth |
| agentic_security | github.com/msoedov/agentic_security | Apache-2.0 | Active, 1.1.0 (2026-12-20) | Not evaluated | |
| agentic-radar | github.com/splx-ai/agentic-radar | Apache-2.0 | v0.14.2 (2026-11-13) | Static scan of agent workflows; not evaluated in depth | |
| AI-Infra-Guard | github.com/Tencent/AI-Infra-Guard | Apache-2.0 | Active, v4.6.14 (2026-12-10) | `aig-mcp-scan --repo DIR -o out.sarif.json`; `aig-skill-scan` (both need `LLM_API_KEY`) | README: the platform has **no authentication**, never expose it. Use the CLIs only |
| cisco mcp-scanner | github.com/cisco-ai-defense/mcp-scanner | Apache-2.0 | Active, 4.8.9 (2026-12-15) | `mcp-scanner --analyzers yara --format raw --server-url URL`; also `--stdio-command`, `--scan-known-configs`, static scan of pre-generated JSON. Global flags go before the subcommand | YARA needs no keys. LLM and Cisco API analyzers send data out. `--stdio-command` executes the server. Supports MCP 2026-07-28 |
| cisco skill-scanner | github.com/cisco-ai-defense/skill-scanner | Apache-2.0 (LICENSE checked; the API says NOASSERTION) | Active, 2.3.4 (2026-12-21) | `skill-scanner scan DIR --use-llm --policy balanced --fail-on-severity high --format sarif --output r.sarif`; `scan-all --recursive`; `scan-repo` | Vendor's own numbers: rules alone catch only about 8%, and with LLM recall is about 50-67%. A clean result is not a safety proof |
| SkillSpector | github.com/NVIDIA/SkillSpector | Apache-2.0 | Active, v2.14.0 (2026-12-15) | `skillspector scan PATH\|URL\|ZIP --no-llm --format sarif\|json --output F`; optional MCP extra; baseline suppression | `--no-llm` still sends dependency names and versions to OSV.dev unless an offline snapshot is configured |
| snyk agent-scan (formerly invariantlabs mcp-scan; old slug redirects) | github.com/snyk/agent-scan | Apache-2.0 | Active, v0.7.5 (2026-12-22) | `uvx snyk-agent-scan@<pin> [path] --json --ci`; needs `SNYK_TOKEN`; output declared experimental and unstable | **Starts stdio MCP servers from configs** to read tool descriptions. `--dangerously-run-mcp-servers` skips consent. Assume descriptions and skill text go to Snyk (inference from the token-based service) |
| cisco a2a-scanner | github.com/cisco-ai-defense/a2a-scanner | Apache-2.0 | Quiet (pushed 2026-04) | A2A agents | Low priority |

Stale or archived: `protectai/llm-guard` (archived), `semgrep/mcp` (archived).

Saber rules for this module:
- Never launch an untrusted stdio MCP server on the host. Run it in a disposable container with no network and no secrets, or scan static tool-list JSON.
- Pin scanner versions. `uvx pkg@latest` is a supply-chain risk.
- Target allowlist for endpoint probing (garak, promptfoo), with request and cost caps.

## 2. Autonomous pentest agents

### 2.1 What "Artex" is
The well-known project is **ARTEX**, originally `Autumn-27/ARTEX`: a Go multi-agent pentest and offensive framework with a Next.js console and PostgreSQL, AGPL-3.0. **The name is ambiguous today** because the original repository was deleted and only forks, rebrands and translations remain. Ask the user which one they mean.

- Per the [CSA research note](https://labs.cloudsecurityalliance.org/research/csa-research-note-artex-agentic-pentest-frameworks-in-the-wi/) (2026-11-16): released July 2026; the author withdrew it on 2026-10-08 citing abuse.
- [Google GTIG](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks) (2026-10-30) reports use by multiple threat actors in real intrusions. CSA also cites an FBI FLASH (not read by me).
- CSA (citing Ostorlab) reports a **trojanized Docker image** (`tomicdd/artex`) with an unauthenticated root shell.
- Forks seen: `BaaRai/ARTEX` (calls itself the community continuation; AGPL-3.0, v0.7.2 2026-12-14; 52.8k stars and 19k forks on an account with 14 repos, which looks unusual for a fork created 2026-10-08, cause unverified), `anonartex/Artex` (35 stars, broadened offensive skills), `ARTEX-AI/ARTEX` and `horizonl/ARTEX` (found by search, but the first returned 404 from the API).

**Recommendation: do not bundle, download or auto-install ARTEX or any fork.** Provenance cannot be established. Ideas worth reimplementing independently (from its README): planner/worker split, scope gate, approval gates, argv-prefix rules, token budgets, findings bound to captured request/response evidence, and treating tool output as untrusted. A detection for exposed ARTEX consoles would be a reasonable defensive feature.

### 2.2 Others

| Tool | License | Status | Headless and output | Safety controls |
|---|---|---|---|---|
| **Strix** (usestrix/strix) | Apache-2.0 | Very active, v1.8.1 (2026-12-11) | `strix -n -t URL\|dir\|repo --scan-mode quick --fail-on high --max-budget 5 --max-turns 100`; exit 0 clean, 2 findings; results in `strix_runs/<run>` (artifact schema unverified); `--instruction-file`, `--target-list`, `--scope-mode diff --diff-base` | Needs Docker sandbox. Telemetry **on by default**: set `STRIX_TELEMETRY=0`. Saves config, possibly with keys, in `~/.strix/cli-config.json`. Can load MCP servers from `~/.strix/mcp-servers.json` |
| **Shannon** (KeygraphHQ/shannon) | AGPL-3.0 plus commercial | Very active, v3.7.0 (2026-12-02) | `npx @keygraph/shannon@latest start -u URL -r /repo`; PDF, Markdown, JSON, SARIF 2.1.0; config YAML with `rules.avoid/focus`, `rules_of_engagement`, `exploit: "false"`, `min_severity` | Docker worker, repo mounted read-only. Docs: **not for production**, mutates data, do not scan untrusted codebases (prompt injection). Scope rules are model instructions, not network enforcement (inference) |
| **PentAGI** (vxcontrol/pentagi) | MIT (EULA.md also sets acceptable use) | Active, v2.3.0 (2026-12-08) | Server, not a CLI: REST and GraphQL with bearer token on `:8443`. No one-shot run command found | Docker sandboxes, execution monitor and tool-call limits. Sandbox Docker access off unless configured. GTIG reports in-the-wild abuse |
| **PentestGPT** (GreyDGL/PentestGPT) | MIT | Active (pushed 2026-12-24), release v1.0.0 (2025-12-24) | `pentestgpt --target X [--mode pentest] --instruction ...`; drives Claude Code or Codex; machine-readable output not found | The full-access policy maps to Claude `bypassPermissions`; legacy mode states there is no sandbox. Run only in a container or VM |
| **CAI** (aliasrobotics/cai) | Mixed: MIT parts plus research-only proprietary additions | **Archived** (vendor moved to commercial CSI) | n/a | Do not integrate |
| **Decepticon** (now BitterSecurity/Decepticon) | Apache-2.0 | Active, v2.2.2 | Red-team agent; not evaluated | High offensive scope |
| **HexStrike AI** (0x4m4/hexstrike-ai) | MIT | Pushed 2026-08 | MCP server over many offensive tools | GTIG and CSA report abuse; broad tool execution surface. Avoid by default |
| **PentestAgent** (GH05TCREW/pentestagent) | MIT | Active | Not evaluated | |
| **Cyber-AutoAgent** | MIT | **Archived** | n/a | |

Wrapping rules for any engine: run in a disposable container or VM; **enforce scope with an egress proxy or firewall**, not only the prompt; block cloud metadata and RFC1918 unless in scope; give no host credentials or Docker socket; set wall-clock and spend caps; keep an audit log; require a written-authorization acknowledgement. Model providers apply cyber safeguards that can interrupt runs (Shannon README).

## 3. AI secure code review

| Tool | License | Status | Headless and output | Notes |
|---|---|---|---|---|
| anthropics/claude-code-security-review | MIT | Pushed 2026-12-22, no releases (pin a SHA) | GitHub Action (JSON results file, PR comments, custom scan and FP-filter instruction files). Also the built-in `/security-review` command; copy and customise `.claude/commands/security-review.md` | README: **not hardened against prompt injection; trusted PRs only** |
| openai/codex-security | Apache-2.0 | Very active (action v0.17.0, 2026-12-23) | `npm i -g @openai/codex-security`; `codex-security scan . [--diff origin/main] [--mode deep] [--path P]`; `--max-cost`, `--dry-run`, SARIF export; imports other scanners' findings | Supports OpenAI, Bedrock, OpenRouter, Fireworks. Cost limit can be overshot by in-flight requests |
| arm/metis | Apache-2.0 | Active, v2.1.0 (2026-11-30) | `metis --codebase-path DIR --output-file r.json`; SARIF triage flow | Builds an index (ChromaDB by default) |
| trailofbits/skills | CC-BY-SA-4.0 | Active | Skills, not a scanner | Share-alike applies if copied |
| protectai/vulnhuntr | AGPL-3.0 | Stale (2025-02) | Python only | Skip |

`claude -p "/security-review"` should work, since the docs say user-invoked skills and custom commands work in `-p`; whether this particular built-in does is unverified.

## 4. Driving coding agents, and shipping Saber

### 4.1 Claude Code (`claude -p`), [docs](https://code.claude.com/docs/en/headless); flags checked against local v2.1.357
Safe default for **judging untrusted data** (no tools, no repo config):
```bash
claude -p "$INSTRUCTIONS" --bare --tools "" --strict-mcp-config \
  --no-session-persistence --output-format json --json-schema "$SCHEMA" \
  --max-budget-usd 0.50 < finding.json
```
- Read `structured_output` (absent on refusal or failure) and check `is_error`; `subtype` can read `success` on API errors. `total_cost_usd` is included.
- **Without `--bare`, `-p` runs the project's hooks and `.mcp.json` servers even in an untrusted folder.** This is critical when scanning third-party repos.
- `--bare` needs `ANTHROPIC_API_KEY` or `apiKeyHelper` (or Bedrock etc.), not a subscription login. Without an API key, try `--safe-mode` or `--restricted` plus `--setting-sources user` (behavior not tested).
- Code exploration: `--tools "Read,Grep,Glob"` with `--permission-mode dontAsk` and `--permission-prompts none`. Never `bypassPermissions` on the host.
- Stdin is capped at 10 MB. Exit 0 on success, 143 on SIGTERM.

### 4.2 Claude Agent SDK
`claude-agent-sdk-python` (v0.2.205, MIT repo) and `-typescript` (v0.3.358). Use is under Anthropic Commercial Terms. Provides hooks, tool-approval callbacks, in-process MCP, structured output. Docs: third-party products may not offer claude.ai login or rate limits without approval, so use API keys. Use a `PreToolUse`-style hook as the scope gate.

### 4.3 Codex (`codex exec`), [docs](https://developers.openai.com/codex/noninteractive) (codex not installed here)
```bash
codex exec --sandbox read-only --ephemeral --ignore-user-config --ignore-rules \
  --skip-git-repo-check --output-schema schema.json -o out.json - < prompt.txt
```
- `--json` gives JSONL events (`thread.started`, `item.*`, `turn.completed` with usage). Read-only sandbox is the default.
- Do not pass `--trust` on scanned repos (project MCP servers run outside the sandbox). `--full-auto` was removed. Set `CODEX_API_KEY` per invocation only.
- Read-only still allows reading files, so keep secrets out of the environment and filesystem.

### 4.4 OpenCode (`opencode run`), local v2.6.7 `--help`
`opencode run --standalone --format json --archived --agent saber-triage --model provider/model "..."`, with `--file` for attachments.
- **No JSON-schema flag**: validate the output yourself and retry.
- Never use `--auto` for untrusted content. Define an agent whose permissions deny shell, edit and web.
- Without `--standalone` it uses a shared background server.
- How it treats project config and plugins in an untrusted directory is unverified; run from an empty temp directory.

### 4.5 Skills ([spec](https://agentskills.io/specification))
`saber/SKILL.md` with YAML frontmatter `name` (max 64, lowercase and hyphens, equals the folder name) and `description` (max 1024, what and when); optional `license`, `compatibility`, `metadata`, `allowed-tools` (experimental). Keep the body under 500 lines with `references/` and `scripts/`. Validate with `skills-ref validate`.

Install paths: Claude Code `.claude/skills/`; Codex `.agents/skills/` and `~/.agents/skills/` ([docs](https://learn.chatgpt.com/docs/build-skills)); OpenCode `.opencode/skills/` and `~/.config/opencode/skills/` ([docs](https://opencode.ai/docs/skills/)). Whether OpenCode also reads `.claude/skills` or `.agents/skills` was not confirmed. Ship a `saber skill install --agent claude|codex|opencode` command.

Do not use `allowed-tools: Bash(saber:*)` to pre-approve intrusive subcommands. Pre-approve only read-only ones (`saber plan`, `saber report`, `saber scan sast`).

### 4.6 MCP server option
Use the official SDK (python-sdk v2.4.1, MIT; typescript-sdk v2.6.0). Current protocol version seen in scanner docs: 2026-07-28. Design: `saber mcp serve` over **stdio only** by default; few coarse tools (`scan`, `get_finding`, `list_findings`, `triage`); scope file fixed at server start and **not changeable by a tool call**; no generic shell tool; paginate and truncate output; long scans return a job ID. CLI plus skill is cheaper in context and should be primary.

### 4.7 Machine contract for the CLI
`--json` / `--format sarif` on every command; JSON on stdout, logs on stderr; documented exit codes (0 clean, 2 findings, 1 error, 3 scope denied); `--non-interactive` fails closed; `--budget`, `--timeout`, `--dry-run`.

## 5. LLM triage and false-positive filtering

### Evidence (abstracts read; numbers are the authors' own)
| Paper | Takeaway |
|---|---|
| [Sifting the Noise, 2601.22952](https://arxiv.org/abs/2601.22952) | Agentic triage removes most SAST noise (OWASP Benchmark FP rate over 92% down to 6.3% at best), but gains depend on model and CWE, and aggressive filtering suppresses true vulnerabilities |
| [ZeroFalse, 2510.02534](https://arxiv.org/abs/2510.02534) | Give the model dataflow traces and code context; CWE-specific prompts beat generic ones |
| [Name-based trust, 2612.00086](https://arxiv.org/abs/2612.00086) | A fake sanitizer in an unseen file (`escapeSql`) drops retained true alerts from 93-97% to 36-74%. Retrieve the callee; allow "needs review" |
| [Prompting and confidence filtering, 2612.35982](https://arxiv.org/abs/2612.35982) | A checklist of concrete exploit evidence beats self-reported confidence (ROC-AUC 0.68-0.70 vs 0.47-0.54) |
| [TriGuard, 2612.40696](https://arxiv.org/abs/2612.40696) | Ask why the rule fired; also surfaces bad rules. Very high benchmark claims, very new preprint |
| [Recall vs precision, 2612.33607](https://arxiv.org/abs/2612.33607) | Recall-first rules plus LLM verifier helps precision, but no tested model improved F1 on recorded vulnerabilities |
| [Adversarial comments, 2602.16741](https://arxiv.org/abs/2602.16741) | Comment injection had no statistically significant effect on detection in 100 samples; SAST cross-referencing was the best defense. Does **not** show that injection is safe for tool-using agents |
| [Design patterns vs prompt injection, 2506.08837](https://arxiv.org/abs/2506.08837); [CaMeL, 2503.18813](https://arxiv.org/abs/2503.18813) | Constrain by architecture: the component reading untrusted data gets no consequential capability |

Also seen in search, not read: adversarial log content against SOC LLMs (2605.24421), issue-comment hijacking of agentic workflows (2605.11229).

### Recommended pipeline
1. **Deterministic first**: normalize to SARIF-like records, fingerprint, deduplicate, apply reachability, KEV/EPSS and baseline.
2. **Context pack**: flagged code, dataflow path, **bodies of called sanitizers and validators**, route and auth config, rule text, CWE checklist.
3. **Judge** with no tools and a strict schema: `verdict: true_positive | false_positive | needs_review`, `evidence[]` (file:line plus quoted text), `unresolved_symbols[]`, `attack_path`, `severity_rationale`.
4. **Verify in code**: cited lines must exist and match. A `false_positive` with unresolved symbols or no evidence becomes `needs_review`.
5. **Never delete.** Suppress with reason, model, prompt version and hash, reversible. Critical and secrets findings are never auto-closed.
6. Optional second judge only for high severity or disagreement. Do not gate on self-reported confidence.
7. Prove exploitability dynamically only in an authorized sandbox.
8. Keep an eval set (OWASP Benchmark plus own labeled findings); track **true-positive retention** first, FP reduction second, per model and CWE. Include planted fake-sanitizer and injection cases.

### Prompt-injection threat model
All of these are attacker-controlled: source, comments, identifiers, READMEs, `CLAUDE.md`/`AGENTS.md`, hooks, `.mcp.json`, HTTP responses, banners, DNS records, logs, scanner messages, MCP tool descriptions, third-party skills.

Controls:
- Separate the **reader** (sees raw data, no tools, schema output) from the **actor** (has tools, sees only validated structured fields, never free text where avoidable).
- Delimit and label untrusted data. This helps but is not a boundary.
- Do not load repo-level agent config (4.1-4.4).
- Sandbox with no secrets and default-deny egress; the scope allowlist is enforced outside the model.
- Scope, approvals and suppression policy can never be changed by model output.
- Escape findings before rendering in terminal or HTML (ANSI escapes, markdown image exfiltration).
- Flag injection-looking text as a finding of its own.
- Redact secrets before sending to any model; offer a local-model mode.
- Treat the agent's memory and inference endpoint as sensitive: history is resent on every call (CSA's account of Amazon's observations).

## 6. Open questions for the user
1. Which "Artex" was meant? If the ARTEX above, confirm Saber should only borrow design ideas.
2. API keys or subscription logins? This decides whether `--bare` and the Agent SDK are usable.
3. May code and findings leave the machine? This decides the LLM scanners, snyk agent-scan and hosted generation.
4. Is AGPL acceptable even as an external subprocess dependency (Shannon)? Legal call, not checked here.
