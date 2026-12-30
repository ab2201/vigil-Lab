# Detection-as-code (Phase 4)

Detections live in git as Sigma rules. Each one is tested against known-bad and known-good
log events on every pull request, reviewed by a person, and deployed to Wazuh in **shadow**
first, then **live**. An AI agent can draft new rules, but only ever as a pull request.

```
reason for a rule ──► agent drafts on a branch ──► PR ──► CI tests ──► you review and merge
(technique, report,    (Sigma + Wazuh XML +           (lint, convert,      │
 missed alert)          test events)                   Sigma replay,        ▼
                                                       Wazuh logtest)   host pulls main ──► Wazuh, shadow (level 3)
                                                                                              │  a quiet week
                                                                        promote PR ◄──────────┘
                                                                            │ merge
                                                                            ▼
                                                                        Wazuh, live (Sigma level) ──► Vigil findings
```

Setting it up on your machines is in [docs/lab/phase4.md](../../docs/lab/phase4.md).

## Key ideas in one line each

| Term | What it means here |
|---|---|
| Sigma | A vendor-neutral YAML format for detection rules. We write Sigma, and a converter writes the Wazuh XML. |
| Known-bad / known-good events | `tests/<rule>/should_match.jsonl` and `should_not_match.jsonl`: one JSON event per line. They are the rule's unit tests. |
| TP / FN / FP | True positive (a known-bad event caught), false negative (one missed), false positive (a known-good event caught). CI fails on any FN or FP. |
| Shared known-good corpus | `tests/_benign/<product>_<category>.jsonl`: everyday events every rule of that log source is also run against. Grow it with real, boring events from your lab. |
| Shadow mode | The rule runs on the live manager at Wazuh level 3. Wazuh stores the hit, but Vigil only reads level 7 and up, so it pages nobody. You count hits for a week. |
| Promote | A small PR that changes the rule's Sigma `status` from `experimental` to `stable`, which raises its Wazuh level. |
| Pull-based deploy (CD) | A timer on the lab host fetches `main` and deploys it. GitHub never connects into your network. |
| Disjunctive normal form | How the converter handles "or": Wazuh ANDs every condition inside one rule, so `a or b` becomes two sibling rules with consecutive ids. |

## Folder layout

```
lab/detections/
  rules/<name>.yml                    Sigma rule (the source of truth)
  wazuh/<name>.xml                    generated Wazuh rules (committed, so you review exactly what deploys)
  tests/<name>/should_match.jsonl     known-bad events
  tests/<name>/should_not_match.jsonl known-good look-alikes
  tests/<name>/live.yml               optional harmless command for live-test
  tests/_benign/*.jsonl               shared known-good corpus per log source
  logsources.yml                      Sigma log source -> Wazuh parent rule and field names
  vigil_detect/                       the tooling (python -m vigil_detect ...)
  deploy/                             the lab host's deploy script, systemd timer, env file examples
  pytests/                            unit tests of the tooling
```

## What is built on Vigil, and what is new

Vigil already has a detection-engineering pipeline (`core/detections`): proposals that move
through draft, lint, replay, tune, convert, shadow and live inside Vigil's database, a Sigma
linter that refuses rules keyed to one host or account, a Sigma replay engine, a Wazuh XML
reader, and a Wazuh sandbox that runs `wazuh-logtest`. This folder does not duplicate any of
that. CI calls Vigil's own code:

| Step | Vigil code it calls |
|---|---|
| Sigma lint (structure, ATT&CK tag, no host/IP/user baked in) | `core.detections.engineering.lint.lint_rule` |
| Sigma replay of every test event | `core.detections.replay.replay_sigma` |
| Wazuh XML parse and lint | `core.detections.wazuh_xml`, `core.detections.lint.lint_wazuh` |

What is new is the git layer around it: rules as files, a Sigma-to-Wazuh converter (no
maintained pySigma Wazuh backend exists), CI that blocks merges, the agent that opens PRs,
and the pull-based deploy. Rules that reach your manager show up in Vigil's detection
inventory on its next Wazuh sync, like any other Wazuh rule.

## Everyday commands

Run from `lab/detections` (Python 3.12 with PyYAML; Docker for `--logtest`):

```bash
python -m vigil_detect test                       # test every rule by hand (see below)
python -m vigil_detect convert                    # write wazuh/*.xml from rules/*.yml
python -m vigil_detect check                      # lint + conversion check + Sigma replay
python -m vigil_detect check --logtest --start-sandbox   # + the real Wazuh engine (Docker)
python -m pytest                                  # tests of the tooling itself
```

### Test a rule by hand

Three commands, from quickest to most realistic. The first two never touch your live Wazuh
and never run the attack.

| Question | Command |
|---|---|
| Do the rules still work? | `python3 -m vigil_detect test`, or `test NAME` to see every event |
| Would this command be caught? | `python3 -m vigil_detect try 'rundll32.exe C:\Users\Public\a.dll,Start'` |
| Does it work on the real system? (after deploying) | `python3 -m vigil_detect live-test NAME` |

- **`--wazuh`** on `test` and `try` also asks the real Wazuh engine, in a throwaway Docker
  container. Without it you get Vigil's Sigma replay alone, which takes a second. Use
  `--wazuh` before a PR: only it shows a stock Wazuh rule winning the event.
- **Put the command in single quotes** for `try`, so your shell leaves `\`, `$` and `%` alone.
  Set `--parent`, `--image` or `--original-name` when a rule looks at those. `--event FILE`
  replays a real alert's JSON (Wazuh dashboard, Inspect > JSON) instead.
- **Keep what you find.** Add `--add-to NAME --expect alert` (or `quiet`, for a false alarm)
  to save the event as a permanent test, with lab names removed. If `test NAME` now fails,
  you have a failing test that proves the gap; change the rule until it passes, then run
  `convert`. Developers call this test-driven development.
- **`live-test`** prints a harmless command, which you run yourself in Command Prompt on the
  Windows test endpoint, then watches the indexer for the alert. `--show` only prints the
  command. The command comes from `tests/NAME/live.yml` (`command`, `marker`, `harmless`,
  optional `cleanup`); its event must also be in `should_match.jsonl`, so CI proves the
  command fires the rule. `marker` is text unique to that command.
- **Leave Defender on.** It may block a live test before Sysmon logs it. The attack was
  stopped, so that is a good result, and `test NAME --wazuh` still covers the rule.

### Write a rule by hand

1. Add `rules/<name>.yml` (copy a starter rule). Set `status: experimental` and the next free
   `wazuh_rule_id` (multiples of 10 from 100200; the agent picks one for you).
2. Add at least one known-bad and one known-good event under `tests/<name>/`. The best
   known-bad event is a real one: save the alert or archive document from the Wazuh indexer
   and add it with `try --event FILE --expect alert --add-to <name>`, which removes your
   hostnames, usernames and addresses (the repo is public) and turns its doubled backslashes
   back into plain Windows text.
3. `python -m vigil_detect convert && python -m vigil_detect test <name> --wazuh`
4. Branch, commit, open a PR.

### Ask the agent

```bash
cd lab/detections
python -m vigil_detect draft --technique T1218.011 --provider ollama-mac --model qwen2.5:7b --logtest
python -m vigil_detect draft --report ~/reports/some-intrusion.txt --provider claude --model <model id>
python -m vigil_detect draft --alert ~/missed-alert.json --provider gemini --model <model id>
```

Providers come from `lab/eval/providers.json`, the same file the Phase 1 eval harness uses
(Ollama, Claude, Gemini, Grok, or any OpenAI-compatible API; keys from environment
variables). The agent needs `GITHUB_TOKEN` (a fine-grained token for this repo with
"Pull requests: write" and "Contents: write") or a logged-in `gh`. Add `--no-pr` to keep
the result as a local commit instead.

The agent's safety rails:

- It works in a separate temporary checkout on `detection/<name>` and pushes only that
  branch, with an explicit refspec. Its code refuses to push anything else.
- It sets `status: experimental` itself, whatever the model wrote, so a merged rule always
  starts in shadow. It never talks to Wazuh.
- Report and alert text is fenced as untrusted input and the model is told not to follow
  instructions inside it. The checks then decide, not the model's say-so.
- A missed alert's event is stripped of computer names, account names, profile paths, SIDs
  and private IP addresses before it is written (`vigil_detect/sanitize.py`). Still read
  every event in the PR: domain names and free text are not touched.
- Every PR states the provider, model, model digest, prompt version and hash, input hash,
  tokens and attempts, and the commit carries a `Drafted-By-Model` trailer.
- If the checks still fail after `--attempts` tries, the PR opens as a draft with the
  failures shown.

### Promote, demote, roll back

```bash
python -m vigil_detect shadow-report            # on the lab host: hits per shadow rule and a verdict
python -m vigil_detect promote <name>           # opens the shadow -> live PR, with the numbers
```

To demote, set `status: experimental` again in a PR. To remove a rule, `git revert` its PR
(or set `status: deprecated`). The next deploy run applies it.

## What the converter supports

The same subset Vigil's Sigma replay evaluates, so both engines always judge the same rule:
field maps and lists of field maps; modifiers `contains`, `startswith`, `endswith`, `all`, `re`
(with `i`, `m`, `s`); wildcards `*` and `?`; conditions with `and`, `or`, `not`, brackets and
`1 of` / `all of`. Not supported: keyword lists, `windash`, `cidr`, `base64`, null values,
aggregations and correlations. Log sources are those in `logsources.yml` (Windows Sysmon and
event channels today).

### When a weak stock rule takes the event first

Wazuh raises one alert per event, and its stock rules answer first. Some of those say very
little: rule 92052 (level 4) fires whenever anything but Explorer or cmd starts `cmd.exe`.
It would keep our shadow rule from ever counting a hit. A rule can name it:

```yaml
wazuh_outranks: [92052]
```

The converter then hangs our rule under that stock rule as well, so ours answers first. Only
the ids under `weak_stock_rules` in `logsources.yml` are allowed, and a unit test keeps every
one below level 5. The stock alert is replaced by our level 3 one, and tools such as Shuffle
may read stock alerts from level 5 up. Use it when `test NAME --wazuh` says a known-bad event
was "caught by a stock Wazuh rule" of level 0 to 4.

A stock rule at level 5 or 6 keeps its event, so the shadow report undercounts there. Rule
92200 (level 6) is the main one: it reads `.json` as JavaScript, so it answers for most AI
agent settings and login files saved under a user folder.

### Hand-written XML

For anything the converter cannot express (a Linux syslog rule, a frequency rule), write
`wazuh/<name>.xml` yourself, keep the Sigma rule beside it for documentation and replay, and
put `vigil-detect: hand-written` in a comment in the file's first three lines. CI then skips
the conversion check but still lints the XML and runs both replays. Use ids from 110000 up.

## What logtest taught us already

The first CI run against Wazuh 4.14.6 showed that two of the certutil rule's known-bad events
are already caught by stock Wazuh rules (92075 and 92016, levels 12 and 13). Wazuh raises one
alert per event and tries stock rules first, so ours never fires on those. CI reports that as
"covered by stock" instead of failing: it is not a gap, but it tells you which part of a new
rule actually adds coverage (here, `-verifyctl` downloads). It also shows a shadow rule cannot
hide a stock alert.

The first live deploy showed that a manager matches Windows values with their JSON escapes
left in: `C:\Users` is `C:\\Users`, and `"` is `\"`. Rules and test events here stay in plain
Windows text. The converter writes the Wazuh patterns for the escaped form and the logtest
replay escapes each event the same way (`vigil_detect/escaping.py`). Hand-written XML has to
match the escaped form itself.

One sandbox-only adjustment: logtest cannot send events on the Windows agent's internal
queue, so the throwaway test container has its stock rule 60000 edited to accept the JSON
decoder (Wazuh's own suggested workaround). That edit never happens on your manager.
