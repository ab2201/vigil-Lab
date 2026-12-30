# Phase 1: the thin slice

Goal: one Wazuh alert becomes an AI-triaged finding, then a case with evidence, then an action that waits for your approval, and the eval harness scores the AI on a golden set. Everything here runs on your own machines; nothing in this file has been run against your live stack yet.

Placeholders: `VIGIL-HOST` is the machine running Vigil, `MODEL-HOST` the machine running Ollama, `INDEXER` the Wazuh indexer. Keep real names out of committed files.

## 0. Before you start (Phase 0 carry-overs)

- [ ] Rotate or retire the old IRIS credentials.
- [ ] Pin a Vigil release: `git fetch upstream --tags && git checkout -b lab/v<version> v<version>` (add `upstream` with `git remote add upstream https://github.com/Vigil-SOC/vigil`). `main` is a development branch.
- [ ] Decide where Vigil runs on VIGIL-HOST: WSL2 (untested upstream) or an Ubuntu VM. An Ubuntu VM avoids the WSL2 networking issues with Ollama listed in the main README.

After a reboot, `lab/windows/Start-Lab.ps1` starts WSL, Docker, Wazuh and Vigil on the lab host and checks Ollama; see [lab/windows/README.md](../../lab/windows/README.md).

## 1. Lock down Ollama, then connect it

Ollama has no authentication. The simplest safe setup keeps it listening only on MODEL-HOST's loopback and reaches it through an SSH tunnel, so it is never on your network at all:

```bash
# On MODEL-HOST: Ollama's default is 127.0.0.1:11434. Check it is not set to 0.0.0.0:
launchctl getenv OLLAMA_HOST        # empty, or 127.0.0.1:11434
# Turn on Remote Login (System Settings > General > Sharing) for your user, keys only.

# On VIGIL-HOST: forward port 11434 on the Docker bridge address (often 172.17.0.1,
# check with `ip addr show docker0`) to MODEL-HOST's loopback, so containers can reach it
# but the LAN cannot.
ssh -N -L 172.17.0.1:11434:127.0.0.1:11434 you@MODEL-HOST
```

Make the tunnel permanent with `autossh` or a systemd unit. If you would rather expose Ollama on the LAN, bind it to MODEL-HOST's address and allow only VIGIL-HOST in the macOS packet filter (`pf`); a Wazuh detection on unexpected callers then watches it (see "Watching the AI itself" in the plan).

In Vigil: **Settings → AI models → Providers & Keys**, add Ollama with the URL the Bifrost container can reach: `http://host.docker.internal:11434` when that name maps to the bridge address above, otherwise `http://172.17.0.1:11434`. Pick `qwen2.5:7b` as the triage model to compare with the old lab.

## 2. Read Wazuh alerts into Vigil

Wazuh alerts come off the Wazuh indexer through Vigil's **Elastic** integration (the indexer is OpenSearch, but Vigil reads `wazuh-alerts-4.x-*` through the Elastic slice; the OpenSearch integration reads Security Analytics findings instead).

1. In the Wazuh dashboard, create an indexer user that can only read `wazuh-alerts-4.x-*`.
2. **Settings → Integrations → Elastic**:
   - `elasticsearch_url`: `https://INDEXER:9200`
   - `username` / `password`: that read-only user
   - `index_pattern`: `wazuh-alerts-4.x-*`
   - `kibana_url`: leave empty (empty means "read the index directly")
   - `min_rule_level`: `7` (the default; lower it only to test)
   - `exclude_rule_groups`: `sca` (the default). Security Configuration Assessment results are hardening findings, not detections, and the "check failed" rule is level 7, so without this they fill triage. Add more groups comma separated; `none` ingests everything.
   - `verify_ssl`: on, with `ca_cert_path` pointing at the Wazuh root CA
3. **Settings → Integrations → Wazuh**: the server API user described in [wazuh-api-user.md](../wazuh-api-user.md) (read-only, plus logtest). Not the indexer user.
4. Start with the SOC daemon: `./start.sh -d`. It polls the sources and auto-triages new findings.

## 3. Walk one alert through

- [ ] Raise a known alert on a test endpoint (for example several failed SSH logins, or a PowerShell command with `-enc`).
- [ ] It appears as a finding in Vigil within the polling interval.
- [ ] The daemon triages it; the verdict, severity and MITRE mapping show on the finding.
- [ ] Open a case from it and attach evidence; check the evidence entry carries a SHA-256 and a custody line.
- [ ] Ask the response agent for a containment step; confirm it waits as an approval request and nothing runs until you approve.
- [ ] Find the run in the agent ledger and the approval in Settings › Audit.

## 4. Build your golden set

You do not have the old 16 alerts, so start a new set from real alerts:

```bash
curl -s --cacert root-ca.pem -u READER:PASSWORD \
  "https://INDEXER:9200/wazuh-alerts-4.x-*/_search" -H 'Content-Type: application/json' \
  -d '{"size": 200, "query": {"range": {"rule.level": {"gte": 7}}}, "sort": [{"timestamp": "desc"}]}' \
  > alerts.json
cd lab/eval && python3 -m vigil_eval skeleton ../../alerts.json > golden/mine.jsonl
```

Label each line (`verdict`, `severity`, `mitre`), keep the label's reasoning in `notes`, and tag injection cases. Aim for 100+, with benign look-alikes and at least 10 injection cases. `golden/` is git-ignored except the starter set: real alerts name your hosts and users.

## 5. Run the eval and pass the gate

```bash
cd lab/eval
python3 -m vigil_eval run --golden golden/mine.jsonl --providers providers.json \
  --provider ollama-mac --model qwen2.5:7b --report
python3 -m vigil_eval gate runs/<run-dir> --gate gate.json
```

Phase 1 passes when:

- [ ] MITRE match is at least 88%, severity exact is over 62%, median latency is 8.6 s or less (old lab targets).
- [ ] `report.md` and `reliability.svg` exist, with self-reported confidence and the calibrated score side by side.
- [ ] Recall is at least 90% and at least 95% of answers pass the schema.

Then compare models and judges on the same set (`--provider claude`, `gemini`, `grok`, or another Ollama model), and keep the best run's `metrics.json` as the baseline for the CI gate.
