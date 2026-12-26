---
id: TM-008
title: A web page or hostile finding attacks the local dashboard
severity: high
stride: Information disclosure
status: draft
response: unset
mitigation-state: non-mitigated
owner:
created: 2026-12-26
updated: 2026-12-26
---

# A web page or hostile finding attacks the local dashboard

## Summary

DNS rebinding or cross-site requests read findings, or finding text executes as script or loads a remote image that exfiltrates data.

## Context

| Field | Value |
|---|---|
| Trust boundary | TB-6 |
| Entry point | EP-5 |

## Response

**Primary response:** unset

**Rationale:** Recommended: mitigate. These controls shape the architecture and are cheaper to build in than add later.

**User decision:** pending walkthrough.

## Existing controls

_No verified controls. Saber is not built._

## Recommended actions

| # | Action | Owner | Tracking |
|---|---|---|---|
| 1 | Bind 127.0.0.1; per-launch token; Host and Origin checks | | none |
| 2 | Render findings as text; strict CSP; no remote assets | | none |
| 3 | Strip terminal escape sequences in CLI output | | none |

## Residual risk

The full scenario applies until the actions are implemented and verified.

## Walkthrough log

| Date | Action |
|---|---|
| 2026-12-26 | Created; mitigation-state: non-mitigated |
