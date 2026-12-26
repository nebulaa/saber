---
id: TM-006
title: Code, secrets or findings leave the machine unexpectedly
severity: high
stride: Information disclosure
status: draft
response: unset
mitigation-state: partially-mitigated
owner:
created: 2026-12-26
updated: 2026-12-26
---

# Code, secrets or findings leave the machine unexpectedly

## Summary

Triage sends code containing secrets to a model, or a tool uploads results or package lists by default.

## Context

| Field | Value |
|---|---|
| Trust boundary | TB-5 |
| Entry point | XP-1, XP-4 |

## Response

**Primary response:** unset

**Rationale:** Recommended: mitigate. These controls shape the architecture and are cheaper to build in than add later.

**User decision:** pending walkthrough.

## Existing controls

| Control | Addresses threat? | Evidence |
|---|---|---|
| Secret findings are not sent; best-effort redaction; --offline skips network tools | partial | `packages/agent/context.ts`, `packages/core/plan.ts` |


## Recommended actions

| # | Action | Owner | Tracking |
|---|---|---|---|
| 1 | Redact secrets before any model call | | none |
| 2 | --no-llm and --offline modes | | none |
| 3 | Telemetry and vendor upload off per adapter | | none |
| 4 | Show each run's external destinations | | none |

## Residual risk

The controls above reduce but do not remove the scenario.

## Walkthrough log

| Date | Action |
|---|---|
| 2026-12-26 | Created; mitigation-state: non-mitigated |
| 2026-12-26 | Milestone 1 controls verified in code; partially-mitigated |
