# 0014. Keep private details out of this repository

- **Status:** Accepted
- **Date:** 2026-12-16
- **Source:** [PR #4](https://github.com/ab2201/vigil-lab/pull/4)

## Why it came up

This repository is a public fork. Files, commit messages and pull requests can be read by anyone and stay in the history.

## Decision

Leave out IP addresses, passwords, real host names, hardware names, account names and personal details. Use `VIGIL-HOST`, `MODEL-HOST` and "lab host" instead.

## Ruled out

- **Making the repository private:** not needed while nothing private is committed and no self-hosted runner is attached.

## What follows from it

- Real alerts, provider settings and evaluation output are git-ignored.
- Open security weaknesses in the live lab are tracked privately, not here.
- Test events copied from real alerts have names removed, and still need reading before they are committed.
