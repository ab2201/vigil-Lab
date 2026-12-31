# 0013. Collect evidence under RFC 3227 and NIST SP 800-86

- **Status:** Proposed
- **Date:** 2026-12-15
- **Source:** Vigil Lab build plan, Phase 2

## Why it came up

Automated evidence collection should follow published guidance, so the results can be defended.

## Decision

Collect in order of volatility, hash at the source, store write-once and record every hand-off. Velociraptor would collect and MinIO with object lock would store.

## Ruled out

- **Full disk images:** slow, large and rarely needed at this scale. Add them for a specific exercise.

## What follows from it

- Nothing is built yet. Confirm the standard and check both tools again before Phase 2 starts.
