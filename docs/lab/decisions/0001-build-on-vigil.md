# 0001. Build on Vigil instead of a custom pipeline

- **Status:** Accepted
- **Date:** 2026-12-08
- **Source:** Lab progress notes; Vigil Lab build plan

## Why it came up

The first version of the lab chained Wazuh, Shuffle, a hand-written triage script and DFIR-IRIS. Most of the effort went into plumbing between the tools.

## Decision

Use [Vigil](https://github.com/Vigil-SOC/vigil) for agents, cases, approvals and audit. Spend our own effort on evaluation, trust, detections and evidence. Keep Wazuh and Sysmon as the detection layer.

## Ruled out

- **Keep extending the custom pipeline:** it meant rebuilding agents, workflows and audit that Vigil already has.

## What follows from it

- Lab additions live in `lab/`, `docs/lab/` and their own workflows, so upstream updates stay easy to merge. The exceptions are small changes to Vigil itself, such as the alert filter in [0006](0006-alert-intake.md).
- Results from the old lab (88% MITRE match, 62% severity match, about 8.6 s per alert) are the score to beat. Its 16 test alerts no longer exist, so the first run on real alerts becomes the new baseline.
