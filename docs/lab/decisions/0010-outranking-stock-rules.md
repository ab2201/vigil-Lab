# 0010. Let our rules answer before weak stock rules

- **Status:** Accepted
- **Date:** 2026-12-30
- **Source:** [PR #11](https://github.com/ab2201/vigil-lab/pull/11), [PR #12](https://github.com/ab2201/vigil-lab/pull/12)

## Why it came up

Wazuh raises one alert per event. Vague stock rules often took an event before a more precise shadow rule could.

## Decision

A rule may name stock rules that it answers before. Only listed IDs are allowed, and all are below level 7, so nothing is taken from Vigil.

## Ruled out

- **Leaving level 5 and 6 stock rules alone (PR #12):** it protected Shuffle, which read alerts from level 5. Shuffle was then stopped, and the change would have hidden most hits of two shadow rules.

## What follows from it

- For matching events, a level 6 stock alert becomes our level 3 alert.
- If anything that reads alerts below level 7 is added, including Shuffle, reopen PR #12 first.
