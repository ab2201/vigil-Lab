# 0011. Retire Shuffle and DFIR-IRIS

- **Status:** Accepted
- **Date:** 2026-12-16 (IRIS), 2026-12-30 (Shuffle)
- **Source:** Lab progress notes; [PR #2](https://github.com/ab2201/vigil-lab/pull/2), [PR #12](https://github.com/ab2201/vigil-lab/pull/12)

## Why it came up

Vigil covers the workflows and cases these two provided. Shuffle was still receiving alerts and using memory on the lab host.

## Decision

DFIR-IRIS is removed. Shuffle is disconnected from Wazuh and stopped, with its data kept.

## Ruled out

- **Keeping them as a second path:** two places to look for the same alert, and more to maintain.
- **Deleting Shuffle's data:** it may return on another machine.

## What follows from it

- Wazuh's integration service being off is now normal.
- Before Shuffle returns, read [0010](0010-outranking-stock-rules.md).
