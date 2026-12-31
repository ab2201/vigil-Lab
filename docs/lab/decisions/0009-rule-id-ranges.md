# 0009. Give each source of Wazuh rules its own ID range

- **Status:** Accepted
- **Date:** 2026-12-30
- **Source:** [PR #8](https://github.com/ab2201/vigil-lab/pull/8)

## Why it came up

Two rules had the same ID as the manager's own tuning rules. Wazuh ignores the second rule with only a warning, so ours would never have fired.

## Decision

100100 to 100199 belongs to the manager's own rules. Converted Sigma rules use 100200 to 109990, in steps of 10. Hand-written XML starts at 110000.

## Ruled out

- **Renumbering the manager's rules:** they were already live, and ours were not deployed yet.

## What follows from it

- Known gap: the deploy check looks up rule IDs only, so it would still report success if another file already used one of them.
