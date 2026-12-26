---
id: TM-014
title: A connected app is steered by findings or reads more than intended
severity: high
stride: Information disclosure
status: draft
response: unset
mitigation-state: partially-mitigated
owner:
created: 2026-12-26
updated: 2026-12-26
---

# A connected app is steered by findings or reads more than intended

## Summary

An app connected to `saber mcp` has a model, often with a shell and network access. Text from a hostile target reaches it through a finding and steers it, or it reads results for projects unrelated to the task and sends them to its provider.

## Context

| Field | Value |
|---|---|
| Trust boundary | TB-2, TB-5 |
| Entry point | EP-2 (through the store) |

## Response

**Primary response:** unset

**Rationale:** Recommended: mitigate what Saber controls; the connected app's permissions are the user's.

**User decision:** pending walkthrough.

## Existing controls

- stdio only; no network listener (`packages/mcp/server.ts`).
- Read-only database handle; no tool scans, fixes or writes.
- No default scope: `--target` or `--all` is required; hidden runs are indistinguishable from missing ones (`test/mcp.test.ts`).
- Control, format and invisible characters replaced; records rebuilt from known fields; strings capped; best-effort secret redaction.
- Results and tool descriptions say the content is untrusted.

## Recommended actions

| # | Action | Owner | Tracking |
|---|---|---|---|
| 1 | Record which app read which run | | none |

## Residual risk

Prompt injection through finding text remains possible; a label does not enforce anything. The connected app's own approvals are the control. Redaction can miss unusual token formats.

## Walkthrough log

| Date | Action |
|---|---|
| 2026-12-26 | Created with the MCP server; mitigation-state: partially-mitigated |
