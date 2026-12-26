# Saber

A command-line security suite. Pinned open-source scanners produce the findings; a model, if you ask it, triages them, looks for logic flaws and proposes fixes.

**Version 0.1, early.** Only scan code and systems you own or are authorized to test.

## Requirements

- Linux x86-64 (developed on WSL2 with Docker Desktop)
- Node 24 or newer, Docker, git
- For `triage`, `review` and model-written fixes: [OpenCode](https://opencode.ai) with a model connected
- For pull requests: the GitHub CLI
- Disk: several GB for images, about 4 GB more for the image vulnerability database

## Install

```sh
git clone <this repository> saber && cd saber
npm ci
npm link                  # puts `saber` on your PATH
saber tools pull
saber doctor
```

## Use

```sh
saber plan ./app                  # what would run
saber scan ./app
saber findings
saber triage                      # model judges findings
saber review                      # model looks for logic flaws
saber fix                         # fixes on a branch in a separate clone; your repository is untouched
saber fix <id> --pr               # draft PR, after you type "yes"
saber dashboard                   # needs: npm ci --prefix apps/dashboard
```

Exit codes: 0 clean, 1 error, 2 findings at or above `--fail-on`, 4 incomplete coverage. `saber help` lists options.

Read the **Coverage** section of every scan. A tool shown as failed, partial or skipped means that area was not fully checked.

## Targets

| Target | Command | Tools | State |
|---|---|---|---|
| Source directory | `saber scan ./app` | Opengrep, Bandit, Kingfisher, OSV-Scanner, Syft, Checkov, Hadolint, zizmor | tested |
| Model files, agent skills, MCP config | (part of a source scan) | ModelAudit, SkillSpector | tested on samples |
| Container image | `saber scan image:alpine:3.20` | Grype, Syft, Kingfisher | tested on small images |
| Web app and API | `saber scan https://… --scope scope.json` | Noir, ZAP, Nuclei, Schemathesis | tested on a sample app only |
| LLM endpoint | `saber scan llm:https://…/v1 --scope scope.json` | garak (small probe set) | **experimental**: tested against a mock only |
| Kubernetes | `saber scan k8s:<context>` | Kubescape | **experimental**: tested on a throwaway local cluster |
| Cloud account | `saber scan cloud:aws` | Prowler | **experimental**: never run with real credentials |

### Testing a live system

Web and LLM targets need a scope file that you write, kept outside the scanned code:

```json
{
  "authorization": "My staging app; I am allowed to test it",
  "allow": ["staging.example.com"],
  "intrusive": false,
  "rateLimit": 10
}
```

`intrusive: true` sends attacks. Use it only against systems where that is acceptable. Add `--source ./app` to discover endpoints from the code.

LLM endpoints read `SABER_LLM_API_KEY` and optionally `SABER_LLM_MODEL`.

## Known limits

- A source scan skips git history, `node_modules` and virtualenvs. A skipped virtualenv makes the exit code 4 unless you pass `--skip-venv`.
- Web scans do not log in, and each tool stops after 10 minutes.
- The scope `rateLimit` is not applied to garak.
- Kubernetes API servers on `127.0.0.1` (kind, k3d) and kubeconfigs that call a login plugin do not work.
- Prowler runs only for user id 1000, and Azure only with service principal variables.
- Test, example and vendored code is ranked "low", not hidden.

## What leaves your machine

- `scan`: package names and versions go to api.osv.dev; vulnerability data and Kubescape policies are downloaded. `--offline` skips tools that need the network.
- `triage`: code around each finding, and functions it calls, go to your model.
- `review`: source files that handle input or access control go to your model, up to `--limit` chunks.
- `fix`: each file being fixed goes to your model in full. `--no-llm` avoids that.
- Secret findings are not sent, and secrets are redacted on a best-effort basis. OpenCode keeps model sessions in its local database.

## Safety

Scanned content is treated as hostile: scanners run in containers, scanner config and ignore comments in the target are not honoured, and the model has every tool denied. Model verdicts and fixes are opinions; check them. See `SECURITY.md` and `threat-model/`.

## Agent skill

`skills/saber/SKILL.md` lets an agent drive the CLI.

```sh
ln -s "$PWD/skills/saber" ~/.claude/skills/saber   # Claude Code, OpenCode
ln -s "$PWD/skills/saber" ~/.agents/skills/saber   # Codex, OpenCode
```

## More

- Accuracy and its limits: `docs/BENCHMARK.md`
- Design: `docs/ARCHITECTURE.md`
- Third-party tools and licences: `THIRD-PARTY.md`
- Development: `CONTRIBUTING.md`

Apache-2.0.
