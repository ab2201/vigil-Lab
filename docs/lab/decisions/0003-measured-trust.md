# 0003. Trust the AI by measurement, not by its own confidence

- **Status:** Accepted
- **Date:** 2026-12-15
- **Source:** [PR #1](https://github.com/ab2201/vigil-lab/pull/1); [eval harness](../../../lab/eval/README.md)

## Why it came up

A model that says "90% sure" is only generating more text. The lab needs to know how often it is right.

## Decision

Score models on a labeled golden set at temperature 0, with a pinned model and prompt and a strict answer format. Compute a calibrated trust score, and record the model's own stated confidence beside it so the gap is visible.

## Ruled out

- **Use the stated confidence alone:** it cannot be checked. It is still logged for comparison.

## What follows from it

- The target is 100 or more labeled alerts, including at least 10 prompt-injection cases.
- Real alerts name hosts and users, so the real golden set stays out of git. Only the synthetic starter set is public.
- The live evaluation is started by hand, because it needs a machine that can reach the model.
