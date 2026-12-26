# Launch criteria for v0.1

A box is ticked only when it has been run and checked on a real input. Anything that cannot be verified here ships marked **experimental** or is left out.

Status on 2026-12-26. Published at https://github.com/nebulaa/saber.

## Targets
- [x] Source directory
- [x] Container image (small images)
- [x] Web app and API, behind a scope file (sample app only)
- [x] Model files and agent skills (sample files only)
- [ ] LLM endpoint: run against a mock only, so experimental
- [ ] Kubernetes: throwaway local cluster only, experimental
- [ ] Cloud account: never run with real credentials, experimental

## Features
- [x] Noise controls: test and vendored code ranked down, dependencies grouped
- [x] Triage and AI review
- [x] `fix` with rescan verification
- [x] Draft pull request (run once, on a private demo repository)
- [x] Dashboard
- [x] MCP server (read-only, stdio): official SDK clients, Claude Code and OpenCode on real results; other apps not tried
- [x] Skill: tried in Claude Code and OpenCode; Codex not tried

## Release quality
- [x] Unit tests and type check pass
- [x] Fresh clone and empty data directory: install, `tools pull`, `doctor`, scan (container images were already cached)
- [x] Independent security review by a second agent, findings fixed and re-checked (not a human audit)
- [x] Saber scans itself with nothing at high or above
- [x] Benchmark not worse than `docs/BENCHMARK.md`
- [x] LICENSE, SECURITY.md, CONTRIBUTING.md, third-party licences
- [x] CI workflow passing on GitHub

## Still open
- `saber fix --pr` on a real project
- Real cloud, cluster and LLM credentials, if those targets should lose "experimental"
- Legal check before distributing anything beyond adapters
