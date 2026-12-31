# 0005. Run Vigil in WSL2 on a pinned release

- **Status:** Accepted
- **Date:** 2026-12-16
- **Source:** Vigil Lab build plan; [Phase 1 runbook](../phase1.md)

## Why it came up

Vigil needs Linux and the lab host runs Windows. Upstream marks WSL2 as untested, and its `main` branch is under active development.

## Decision

Run Vigil beside Wazuh in WSL2 (Ubuntu 24.04), using Docker Engine inside WSL. Pin Vigil to a release tag, currently v1.3.0.

## Ruled out

- **An Ubuntu virtual machine:** cleaner, but not needed yet. Look again when the lab grows or WSL2 misbehaves.
- **Docker Desktop:** the lab already used Docker Engine inside WSL.
- **Following upstream `main`:** it can change under us at any time.

## What follows from it

- Merging a change to Vigil's own code here does not reach the running copy. It has to be applied to the pinned branch, and Vigil restarted.
- Detection rules are different: they deploy from `main`, see [0008](0008-pull-based-deploy.md).
