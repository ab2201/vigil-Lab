# Phase 4: detection-as-code

Goal: detections are files in git. Each one is tested on every pull request against
known-bad and known-good events, approved by you, deployed to Wazuh in shadow (records
hits, pages nobody), and promoted to live after a quiet week. An AI agent drafts rules
from an ATT&CK technique, a threat report or a missed alert, but only ever as a pull
request. How the pieces work is in [lab/detections/README.md](../../lab/detections/README.md).

What has been tested, and what has not:

- Tested in a cloud container: the converter and CI checks, Wazuh 4.14.6 logtest on every
  test event, the agent's draft, fail, fix and commit loop (with a stand-in model), the
  agent's branch push to a scratch remote, promotion, and `deploy` against a Wazuh 4.14.6
  manager container using the least-privilege API user below (upload, validate, restart,
  rules loaded, idempotent second run, refused bad file).
- **Not yet run on a live lab host**, and not yet with a real model or a real GitHub token.
  The steps below are that first run.

Placeholders: `MANAGER` is the Wazuh manager container in WSL (wazuh-docker's single-node
names it `single-node-wazuh.manager-1`; check with `docker ps`). Keep real names out of
committed files.

## 0. Before you start

- [ ] Phase 1 is set up far enough that Wazuh alerts reach Vigil (Elastic integration,
      `min_rule_level` 7). Shadow mode depends on that threshold.
- [ ] Your Windows test endpoints run Sysmon, and their Wazuh agents collect
      `Microsoft-Windows-Sysmon/Operational`. The starter rules read Sysmon event 1.

## 1. Protect `main` on GitHub (5 minutes)

This is what makes "the agent never pushes to main" true even if a tool misbehaves.

**Settings › Rules › Rulesets › New branch ruleset**, target the default branch:

- [ ] Restrict deletions; Block force pushes.
- [ ] Require a pull request before merging (1 approval is fine; you approve your own
      agent's PRs, so leave "dismiss stale approvals" on).
- [ ] Require status checks to pass: **Lint, convert and Sigma replay** and **Wazuh logtest
      replay** (they appear in the list after the workflow has run once). Tick "Require
      branches to be up to date before merging": two open PRs could pick the same Wazuh
      rule id, and this makes the second one re-run CI after the first merges.
      (The detection workflow runs on every PR, whatever it touches, so these required
      checks never leave an unrelated PR waiting.)

**Settings › Actions › General**: "Require approval for all external contributors" for
fork pull requests. The repo is public; every CI job runs on GitHub's own runners with no
secrets, so there is no self-hosted runner for strangers to reach.

## 2. Check that shadow hits are stored

Wazuh writes alerts from level 3 up by default. Confirm in WSL:

```bash
docker exec MANAGER grep log_alert_level /var/ossec/etc/ossec.conf   # expect 3
```

## 3. Create the deploy API user on the manager

A separate Wazuh API user that may only read and write rule files and validate and restart
the manager. It is not Vigil's read-only API user and not the indexer user. Run in WSL,
using the Wazuh API admin login (wazuh-docker's is `wazuh-wui` unless you changed it; type
it at the prompt, it is not stored):

```bash
H=https://localhost:55000
read -rp "Wazuh API admin user: " ADMIN; read -rsp "password: " ADMINPW; echo
T=$(curl -sk -u "$ADMIN:$ADMINPW" -X POST "$H/security/user/authenticate?raw=true")
A=(-sk -H "Authorization: Bearer $T" -H "Content-Type: application/json")

curl "${A[@]}" -X POST "$H/security/policies" -d '{"name":"vigil_deploy_rules","policy":{"actions":["rules:read","rules:update","rules:delete"],"resources":["*:*:*","rule:file:*"],"effect":"allow"}}'
curl "${A[@]}" -X POST "$H/security/policies" -d '{"name":"vigil_deploy_manager","policy":{"actions":["manager:read","manager:restart"],"resources":["*:*:*"],"effect":"allow"}}'
curl "${A[@]}" -X POST "$H/security/roles" -d '{"name":"vigil_deployer"}'
# Note the ids printed above, then link them:
curl "${A[@]}" -X POST "$H/security/roles/ROLE_ID/policies?policy_ids=RULES_POLICY_ID,MANAGER_POLICY_ID"
read -rsp "new password for vigil-deployer (8+ chars, upper, lower, digit, symbol): " DPW; echo
curl "${A[@]}" -X POST "$H/security/users" -d "{\"username\":\"vigil-deployer\",\"password\":\"$DPW\"}"
curl "${A[@]}" -X POST "$H/security/users/USER_ID/roles?role_ids=ROLE_ID"
```

(`-k` skips the certificate check. The Wazuh API's certificate is self-signed by default,
and these calls never leave the lab host, so that is acceptable here; the deploy tool allows
it only for localhost, with `--insecure-localhost`. If you give the API a certificate
from your own CA, set `WAZUH_CA_FILE` and drop the flag.) The same policies are in
`lab/detections/deploy/deployer-role.json`.

## 4. Set up the deploy clone in WSL

A separate clone that only the timer uses, so your own edits never deploy by accident.

```bash
sudo apt install -y python3-yaml git
git clone https://github.com/ab2201/vigil-lab.git ~/vigil-lab-deploy
mkdir -p ~/.config/vigil-detect
cp ~/vigil-lab-deploy/lab/detections/deploy/deploy.env.example ~/.config/vigil-detect/deploy.env
chmod 600 ~/.config/vigil-detect/deploy.env
nano ~/.config/vigil-detect/deploy.env      # vigil-deployer and its password
```

Dry run, then the first real deploy:

```bash
cd ~/vigil-lab-deploy/lab/detections
python3 -m vigil_detect deploy --dry-run                       # prints the file it would upload
~/vigil-lab-deploy/lab/detections/deploy/deploy-from-main.sh --insecure-localhost
```

Expect `deployed; manager restarted`. A second run should say `nothing to do`. The deploy log is
`~/.local/state/vigil-detect/deploys.jsonl`: commit, time, file hash and rule ids for each
deploy. The file lands in the manager's `etc/rules`, which wazuh-docker keeps on a volume,
so it survives container restarts.

## 5. Turn on the timer

WSL Ubuntu 24.04 runs systemd by default (check `/etc/wsl.conf` has `systemd=true` under
`[boot]`).

```bash
mkdir -p ~/.config/systemd/user
cp ~/vigil-lab-deploy/lab/detections/deploy/vigil-detect-deploy.{service,timer} ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now vigil-detect-deploy.timer
loginctl enable-linger "$USER"             # run the timer even with no WSL shell open
systemctl --user list-timers vigil-detect-deploy.timer
journalctl --user -u vigil-detect-deploy.service -n 20
```

The timer only runs while WSL is running, which your lab start script takes care of.

## 6. Watch a shadow rule fire

Needs the read-only indexer login from step 8 (`indexer.env`). In WSL:

```bash
cd ~/vigil-lab-deploy/lab/detections
python3 -m vigil_detect live-test powershell_encoded_command
```

It prints a harmless command. Run that in **Command Prompt** on a Windows test endpoint with
Sysmon, and the tool tells you when the alert arrives. (From PowerShell, Wazuh's own rule
92057 catches this one first, so ours would not show.) `live-test` with no name lists the
other rules. If Defender blocks a command, leave Defender on and try another rule.

- [ ] `CAUGHT by powershell_encoded_command`, rule 100100 or 100101, level 3. In the Wazuh
      dashboard the same alert is under `rule.groups: vigil_shadow`.
- [ ] Nothing new appears in Vigil (level 3 is below its threshold of 7).

## 7. Run the agent

On the machine you develop on (it needs the repo, Python 3.12 with PyYAML, and Docker for
`--logtest`):

```bash
cd lab/detections
cp ../eval/providers.example.json ../eval/providers.json   # if you have not already (Phase 1)
export GITHUB_TOKEN=...     # fine-grained, this repo only: Pull requests write, Contents write
python -m vigil_detect draft --technique T1218.011 --provider ollama-mac --model qwen2.5:7b --logtest
```

- [ ] A PR appears from `detection/<name>`, with the reason, the check table and the
      provenance block. CI runs on it.
- [ ] Read the rule and every test event (no real hostnames, users or addresses), then
      approve and merge, or ask for changes.
- [ ] Within 15 minutes the deploy log shows the new commit.

Try the other inputs too: `--report` with a threat report saved as text, and `--alert`
with a missed alert's JSON copied from the Wazuh dashboard (Inspect › JSON).

## 8. Promote after a quiet week

```bash
cp ~/vigil-lab-deploy/lab/detections/deploy/indexer.env.example ~/.config/vigil-detect/indexer.env
chmod 600 ~/.config/vigil-detect/indexer.env    # the read-only indexer user from Phase 1
cd ~/vigil-lab-deploy/lab/detections
python3 -m vigil_detect shadow-report --ca-file /path/to/root-ca.pem   # the indexer's root CA
```

Then, from the clone you develop in (it can push; the deploy clone should stay read-only):

```bash
python -m vigil_detect promote <name>    # needs GITHUB_TOKEN; adds the shadow numbers if it can reach the indexer
```

`shadow-report` counts each shadow rule's hits per day, the top process images, and its
days on `main`, and gives a verdict: wait, too noisy, or ready. Every shadow hit is a likely
false positive unless you can explain it. Merge the promote PR when you are happy; the next
deploy raises the rule's level and Vigil starts turning its alerts into findings.

To roll back anything: `git revert` the PR on GitHub (or with a PR), and the next deploy
removes or reverts the rule.

## Phase 4 is done when

- [ ] `main` is protected and both detection checks are required.
- [ ] The deploy timer has deployed at least once, with a log line.
- [ ] A test command raised a shadow alert from a deployed rule.
- [ ] The agent opened at least one PR from a real model that passed CI and you merged.
- [ ] One rule went through a shadow week and a promote PR to live.

Metrics to track: rules shipped, shadow false-positive rate per rule
(hits a day in shadow), ATT&CK techniques covered, and how often the agent's first draft
passed CI per model.
