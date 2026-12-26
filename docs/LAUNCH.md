# Launch criteria for v0.1

A box is ticked only when it has been run and checked on a real input. Anything that cannot be verified here ships marked **experimental** or is left out.

Status on 2026-12-26.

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
- [ ] Draft pull request: written, never run against a real repository
- [x] Dashboard
- [ ] Skill: written, not yet tried inside Claude Code, OpenCode or Codex

## Release quality
- [x] Unit tests and type check pass
- [x] Fresh clone and empty data directory: install, `tools pull`, `doctor`, scan (container images were already cached)
- [x] Independent security review by a second agent, findings fixed and re-checked (not a human audit)
- [x] Saber scans itself with nothing at high or above
- [x] Benchmark not worse than `docs/BENCHMARK.md`
- [x] LICENSE, SECURITY.md, CONTRIBUTING.md, third-party licences
- [ ] CI workflow: written, never run

## Needs the owner
- Publishing the repository, then checking that CI passes
- Turning on private vulnerability reporting, which `SECURITY.md` relies on
- One pull request from `saber fix --pr` against a real GitHub repository
- Real cloud, cluster and LLM credentials, if those targets should lose "experimental"
- Legal check before distributing anything beyond adapters
