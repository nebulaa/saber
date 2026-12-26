# Saber

A CLI DevSecOps suite: deterministic scanning, agent-assisted triage.

**Early development.** It scans source directories. Container images, DAST, cloud, AI targets, fix PRs, skills and the dashboard are designed but not built. See `docs/ARCHITECTURE.md`.

Only scan code and systems you own or are authorized to test.

## Requirements

Linux x86-64, Node 24+, Docker, git. Triage also needs [OpenCode](https://opencode.ai) with a model connected.

## Use

```sh
npm install                              # only needed for typecheck
node packages/cli/saber.ts tools pull    # pinned scanners and rules, a few GB
node packages/cli/saber.ts doctor
node packages/cli/saber.ts plan  ./app
node packages/cli/saber.ts scan  ./app
node packages/cli/saber.ts triage        # sends code to your model
node packages/cli/saber.ts review        # model looks for logic flaws
node packages/cli/saber.ts findings
```

`npm link` makes `saber` available as a command. `--help` lists options.

Exit codes: 0 clean, 1 error, 2 findings at or above `--fail-on`, 4 incomplete coverage.

## Scanners

| Area | Tools |
|---|---|
| Code | Opengrep (GitLab MIT rules plus `rules/`), Bandit |
| Secrets | Kingfisher, without live verification |
| Dependencies | OSV-Scanner, Syft |
| Infrastructure and CI | Checkov, Hadolint, zizmor |

## What leaves your machine

- `scan`: package names and versions go to api.osv.dev. `--offline` skips that.
- `review`: whole source files that handle input or access control go to your model, up to `--limit` chunks.
- `triage`: code around each finding, and functions it calls, go to your model. Secret findings are not sent, and secrets are redacted on a best-effort basis. OpenCode keeps these sessions (archived) in its local database.

## Safety

Scanned projects are treated as hostile: scanners run in containers with read-only source and no network (except OSV-Scanner), scanner config and ignore comments in the target are not honoured, and the triage model has every tool denied. A model dismissal only stands if the lines it cites exist. Nothing is deleted.

Model verdicts are opinions. Check them before acting.

## Accuracy

See `docs/BENCHMARK.md` for measured results and their limits.

## Development

```sh
npm test
npm run typecheck
```
