---
id: TM-004
title: Active testing hits a system the operator may not test
severity: critical
stride: Denial of service
status: draft
response: unset
mitigation-state: non-mitigated
owner:
created: 2026-12-26
updated: 2026-12-26
---

# Active testing hits a system the operator may not test

## Summary

A typo, redirect, DNS answer, linked host or agent decision sends intrusive traffic to a third party or production, causing damage and legal exposure.

## Context

| Field | Value |
|---|---|
| Trust boundary | TB-4 |
| Entry point | EP-1 |

## Response

**Primary response:** unset

**Rationale:** Recommended: mitigate. These controls shape the architecture and are cheaper to build in than add later.

**User decision:** pending walkthrough.

## Existing controls

_No verified controls. Saber is not built._

## Recommended actions

| # | Action | Owner | Tracking |
|---|---|---|---|
| 1 | Scope file required for light and intrusive tools, stored outside the repo | | none |
| 2 | Enforce at network level, not in prompts; recheck resolved IPs and redirects | | none |
| 3 | Block metadata and private ranges unless listed; rate and time limits | | none |
| 4 | The agent cannot edit scope | | none |
| 5 | Per-run approval for exploit and credential tools | | none |

## Residual risk

The full scenario applies until the actions are implemented and verified.

## Walkthrough log

| Date | Action |
|---|---|
| 2026-12-26 | Created; mitigation-state: non-mitigated |
