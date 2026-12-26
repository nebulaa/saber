---
id: TM-009
title: A fix PR introduces a vulnerability or backdoor
severity: high
stride: Tampering
status: draft
response: unset
mitigation-state: non-mitigated
owner:
created: 2026-12-26
updated: 2026-12-26
---

# A fix PR introduces a vulnerability or backdoor

## Summary

Injected or mistaken model output adds a weakened check or a hostile dependency, and a reviewer trusts the security tool's PR.

## Context

| Field | Value |
|---|---|
| Trust boundary | TB-3 |
| Entry point | EP-2 |

## Response

**Primary response:** unset

**Rationale:** Recommended: mitigate. These controls shape the architecture and are cheaper to build in than add later.

**User decision:** pending walkthrough.

## Existing controls

_No verified controls. Saber is not built._

## Recommended actions

| # | Action | Owner | Tracking |
|---|---|---|---|
| 1 | Draft PRs only; never merge or push to default branch | | none |
| 2 | Rescan the diff and reject new findings | | none |
| 3 | Flag CI, auth and unrelated dependency changes | | none |
| 4 | Run repo tests only in a sandbox, opt-in | | none |

## Residual risk

The full scenario applies until the actions are implemented and verified.

## Walkthrough log

| Date | Action |
|---|---|
| 2026-12-26 | Created; mitigation-state: non-mitigated |
