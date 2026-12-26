---
id: TM-013
title: Saber's own repo or release is compromised
severity: critical
stride: Tampering
status: draft
response: unset
mitigation-state: non-mitigated
owner:
created: 2026-12-26
updated: 2026-12-26
---

# Saber's own repo or release is compromised

## Summary

Saber is open source and runs next to users' credentials and code. A malicious contribution (for example a changed image digest in an adapter), a hijacked CI workflow or a stolen publishing token would reach every user.

## Context

| Field | Value |
|---|---|
| Trust boundary | Project repo and release channel to user machines |
| Entry point | Pull requests, CI workflows, package publishing |

## Response

**Primary response:** unset

**Rationale:** Recommended: mitigate. These controls shape the architecture and are cheaper to build in than add later.

**User decision:** pending walkthrough.

## Existing controls

_No verified controls. Saber is not built._

## Recommended actions

| # | Action | Owner | Tracking |
|---|---|---|---|
| 1 | Protected default branch and required review | | none |
| 2 | CI actions pinned by SHA, least-privilege tokens, no secrets on fork PRs | | none |
| 3 | Publish with trusted publishing and signed provenance | | none |
| 4 | Extra review for changes to images, digests, adapters and command flags | | none |
| 5 | Run Saber on its own repo | | none |

## Residual risk

The full scenario applies until the actions are implemented and verified.

## Walkthrough log

| Date | Action |
|---|---|
| 2026-12-26 | Created; mitigation-state: non-mitigated |
