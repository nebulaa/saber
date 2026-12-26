# Launch criteria for v0.1

A box is ticked only when it has been run and checked on a real input. Anything that cannot be verified here is shipped marked **experimental** or left out.

## Targets
- [ ] Source directory
- [ ] Container image
- [ ] Web app and API, behind a scope file
- [ ] Model files and agent skills
- [ ] LLM endpoint
- [ ] Kubernetes and cloud account (experimental without real credentials)

## Features
- [ ] Noise controls: test and vendored code ranked down, dependencies grouped
- [ ] Triage and AI review
- [ ] `fix` with rescan verification, and draft PRs behind confirmation
- [ ] Dashboard
- [ ] Skills for Claude Code, OpenCode and Codex

## Release quality
- [ ] Unit tests and type check pass
- [ ] Clean-machine install works from the README
- [ ] Independent security review of Saber, findings fixed
- [ ] Saber scans itself with nothing unexplained at high or above
- [ ] Benchmark not worse than `docs/BENCHMARK.md`
- [ ] LICENSE, SECURITY.md, CONTRIBUTING.md, third-party licences, CI workflow

## Needs the owner
- Publishing the repository or packages
- Real cloud credentials, and a real GitHub repo to open a pull request against
- Legal check before distributing anything beyond adapters
