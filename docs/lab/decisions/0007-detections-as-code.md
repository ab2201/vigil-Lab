# 0007. Write detections as code, shadow first

- **Status:** Accepted
- **Date:** 2026-12-29
- **Source:** [PR #3](https://github.com/ab2201/vigil-lab/pull/3), [PR #7](https://github.com/ab2201/vigil-lab/pull/7), [PR #10](https://github.com/ab2201/vigil-lab/pull/10); [detections README](../../../lab/detections/README.md)

## Why it came up

Rules edited by hand on a live manager have no history, no tests and no easy way back.

## Decision

Each detection is a Sigma file with known-bad and known-good events. Every pull request tests it in Vigil's Sigma replay and in the real Wazuh engine. A merged rule runs in shadow (level 3, recorded only), and a second small pull request promotes it to live. An AI agent may draft rules, but only as pull requests.

## Ruled out

- **Writing Wazuh XML directly:** it ties the rules to one product. Hand-written XML is still accepted when Sigma cannot express a rule.
- **Going live on merge:** the false-alarm rate is unknown until a rule has met real activity.
- **Testing with one engine:** Sigma replay alone does not show a stock Wazuh rule taking the event first.

## What follows from it

- Aim for about a week in shadow, then promote, tune, keep or retire.
- The older tuning rules on the live manager are still outside git.
