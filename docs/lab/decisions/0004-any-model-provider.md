# 0004. Local model by default, any provider by configuration

- **Status:** Accepted
- **Date:** 2026-12-15
- **Source:** [PR #1](https://github.com/ab2201/vigil-lab/pull/1), [PR #5](https://github.com/ab2201/vigil-lab/pull/5); [30B model runbook](../local-30b-model.md)

## Why it came up

Model quality changes monthly. Tying the lab to one vendor would make fair comparison hard.

## Decision

Triage runs on a local `qwen2.5:7b` through Ollama. Hosted models are allowed, and both the tested model and the judge are chosen in a config file. A new model replaces the current one only if it wins on the golden set.

## Ruled out

- **Local models only:** no way to compare against stronger models.
- **Switching to a larger model on reputation:** a dense 30B model is expected to be slower than the 7B on the lab's hardware, so it has to earn the switch.

## What follows from it

- The 30B trial is written up as a runbook. No result is recorded yet, so the 7B stays.
- Alerts sent to a hosted model leave the lab. Check what they contain first.
