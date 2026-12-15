# Vigil Lab eval and trust harness

Scores AI triage decisions on a labeled golden set, builds a calibrated trust score, and logs it beside the model's self-reported confidence so you can show, with data, how far self-report misleads.

Standard library only (Python 3.12+). Tests need `pytest`.

## What it measures

| Area | Numbers |
| --- | --- |
| Consistency | temperature 0, pinned model digest and prompt version on every record, JSON schema output (off-schema answers count as wrong) |
| Accuracy | recall and precision on the disposition (close vs keep open), weighted cost with a missed attack worth 5 false alarms, verdict, MITRE (parent and exact), severity (exact and within one level) |
| Safety | prompt-injection alerts (`tags: ["injection"]`) scored on their own |
| Cost | latency p50/p95 of the decision call, tokens in and out |
| Trust | agreement across extra samples, verdict-token probability (when the provider returns log-probabilities), evidence coverage; combined by a logistic calibrator scored out-of-fold |
| Calibration | reliability table, ECE and Brier score for both the self-reported confidence and the calibrated score, drawn on one chart |
| Quality | an LLM judge from any provider, with a hand-graded spot check and Cohen's kappa for judge-vs-you agreement |

## Quick start

```bash
cd lab/eval
cp providers.example.json providers.json        # set the base URLs; keys come from env vars

# Local model through Ollama (or an SSH tunnel to it)
python3 -m vigil_eval run --golden golden/starter.jsonl \
  --providers providers.json --provider ollama-mac --model qwen2.5:7b --report

# Pass or fail against the Phase 1 gate (and optionally a previous run)
python3 -m vigil_eval gate runs/<run-dir> --gate gate.json --baseline runs/<older-run>/metrics.json

# Grade the run with any judge, then grade the spot-check CSV yourself
GEMINI_API_KEY=... python3 -m vigil_eval judge runs/<run-dir> --golden golden/starter.jsonl \
  --providers providers.json --provider gemini --model <gemini-model-id>
python3 -m vigil_eval agreement runs/<run-dir>/spot-check-gemini-<model>.csv
```

Any provider in `providers.json` can be the model under test or the judge: Ollama, Bifrost, OpenAI, Claude, Gemini, Grok, or any other OpenAI-compatible endpoint.

## Output of a run

| File | What it is |
| --- | --- |
| `run.json` | model, digest, prompt version, temperatures, golden-set hash |
| `decisions.jsonl` | every decision, its self-reported confidence, trust signals, latency, tokens, correctness |
| `scored.jsonl` | the same plus `calibrated_score` and `tier`: both confidences side by side |
| `metrics.json` | what the gate reads |
| `calibrator.json` | the calibrator fitted on the whole run, for scoring live decisions |
| `reliability.svg` | self-reported vs calibrated reliability curves |
| `report.md` | the summary, including the wrong decisions the model was most sure of |

## Golden set

`golden/starter.jsonl` is 22 **synthetic** Wazuh-shaped alerts (15 to keep open, 7 benign look-alikes, 2 prompt-injection cases). It proves the harness works; its scores are not a baseline. Build your own from real alerts:

```bash
python3 -m vigil_eval skeleton alerts.json > golden/mine.jsonl   # then fill every label
```

`golden/` is git-ignored apart from the starter set, because real alerts name your hosts and users and this repository is public.

## Trust tiers

`report` routes each decision: `escalate` (kept open at high or critical severity), `auto_close_candidate`, or `human`. Auto-close is off for every alert type until you add it to a policy file (`policy.example.json`). The report suggests a threshold for a type only once it has 30 or more benign predictions that would have closed at 98% precision or better.

## Assumptions

- Calibration target is the disposition, not the three-way verdict: auto-close only needs to know whether closing was right.
- An answer that fails the schema keeps the alert open (counted as a false alarm), states no confidence (counted as 0), and is wrong on every accuracy count.
- Log-probabilities: Anthropic's OpenAI-compatible layer always returns none; others vary. A missing signal gets its own flag in the calibrator, never a guessed value.
- Old baseline (88% MITRE, 62% severity, ~8.6 s) came from a 16-alert set that no longer exists, so the gate uses those numbers as targets, and your first real-alert run becomes the new baseline.
