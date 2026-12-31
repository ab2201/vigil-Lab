# 0008. The lab pulls rule deploys, GitHub never connects in

- **Status:** Accepted
- **Date:** 2026-12-29
- **Source:** [PR #3](https://github.com/ab2201/vigil-lab/pull/3), [PR #9](https://github.com/ab2201/vigil-lab/pull/9); [Phase 4 runbook](../phase4.md)

## Why it came up

Merged rules have to reach a Wazuh manager on a private network, and this repository is public.

## Decision

A timer on the lab host checks `main` every 15 minutes, re-runs the checks and deploys. It uses its own clean clone and a Wazuh API login limited to rule files and restarts.

## Ruled out

- **A self-hosted GitHub runner:** this was the original plan. On a public repository, a stranger's pull request could run code on the lab host.

## What follows from it

- All pull request checks run on GitHub's machines and hold no secrets.
- The deployed file carries the commit id, so **any** merge to `main` restarts the Wazuh manager once, even a documentation change.
- To undo a rule, revert its pull request.
