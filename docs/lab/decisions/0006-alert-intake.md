# 0006. Read alerts from the Wazuh indexer, level 7 and up

- **Status:** Accepted
- **Date:** 2026-12-16, filter added 2026-12-30
- **Source:** [PR #5](https://github.com/ab2201/vigil-lab/pull/5); [Phase 1 runbook](../phase1.md)

## Why it came up

Vigil's Wazuh integration answers questions about rules and agents. It does not deliver alerts.

## Decision

Vigil polls the Wazuh indexer through its Elastic integration, with a login that can only read the alert indices. It takes alerts of level 7 and up, and skips Security Configuration Assessment (SCA) results.

## Ruled out

- **The OpenSearch integration:** it reads a different kind of record (Security Analytics findings), not Wazuh alerts.
- **A custom forwarder:** held as the fallback, and not needed once the Elastic route worked.
- **Taking in SCA results:** they are hardening findings, not detections, and they filled the triage queue.

## What follows from it

- Level 7 is the line between "recorded" and "seen by the AI". Shadow rules in [0007](0007-detections-as-code.md) depend on it, so change both together.
