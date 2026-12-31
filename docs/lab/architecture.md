# Lab diagram

What runs in the lab today and how the parts connect. The reasons are in the [decision log](decisions/README.md).

**Last checked:** 2026-12-30, against project notes and merged pull requests. This was not a fresh inspection of the running machines.

```mermaid
flowchart TB
    repo["GitHub repository<br/>rules, tests, pull request checks"]

    subgraph host["Lab host (Windows)"]
        endpoint["Windows with Sysmon<br/>and the Wazuh agent"]
        subgraph wsl["WSL2, Ubuntu 24.04"]
            timer["Deploy timer<br/>every 15 minutes"]
            manager["Wazuh manager<br/>applies the rules"]
            indexer["Wazuh indexer<br/>stores alerts"]
            vigil["Vigil<br/>triage, cases, approvals"]
        end
    end

    subgraph model["Model host"]
        ollama["Ollama<br/>qwen2.5:7b"]
    end

    person(["Analyst"])

    endpoint -->|"events"| manager
    manager -->|"alerts, level 3 and up"| indexer
    indexer -->|"alerts, level 7 and up"| vigil
    vigil <-->|"alert out, verdict back"| ollama
    vigil <-->|"proposed action, approval"| person
    person -->|"merges pull requests"| repo
    repo -->|"timer pulls merged rules"| timer
    timer -->|"uploads rules, restarts"| manager
```

## The two paths

**An alert:** Sysmon records activity on Windows, and the Wazuh agent sends it to the manager. The manager applies the rules and the indexer stores the alerts. Vigil polls the indexer for level 7 and up, leaving out configuration-check (SCA) results, and asks the model for a verdict. Anything that would change a system waits for approval.

**A rule:** A Sigma rule is tested on a pull request. After the merge, the lab host pulls it and deploys it in shadow, at level 3. Wazuh records its hits, and Vigil does not see them until the rule is promoted.

## Parts

| Part | Job | Decision |
| --- | --- | --- |
| Sysmon and the Wazuh agent | Record and send Windows activity | [0001](decisions/0001-build-on-vigil.md) |
| Wazuh manager and indexer | Apply rules, store alerts | [0001](decisions/0001-build-on-vigil.md), [0006](decisions/0006-alert-intake.md) |
| Vigil v1.3.0 | AI triage, cases, approvals, audit | [0002](decisions/0002-human-approval.md), [0005](decisions/0005-vigil-in-wsl2.md) |
| Ollama | Runs the local model | [0004](decisions/0004-any-model-provider.md) |
| GitHub and the deploy timer | Test rules, then deploy them | [0007](decisions/0007-detections-as-code.md), [0008](decisions/0008-pull-based-deploy.md) |

Vigil can also ask the Wazuh manager about rules and agents through its API. The diagram leaves this out because no alerts travel that way.

## Not in the diagram

| Part | State | Decision |
| --- | --- | --- |
| Shuffle | Disconnected and stopped on 2026-12-30, data kept. It may return on another machine | [0011](decisions/0011-retire-shuffle-and-iris.md) |
| DFIR-IRIS | Removed on 2026-12-16 | [0011](decisions/0011-retire-shuffle-and-iris.md) |
| Evidence collection and write-once storage | Planned, Phase 2 | [0013](decisions/0013-evidence-standard.md) |
| Isolated test and malware networks | Planned, Phase 3 | [0012](decisions/0012-isolated-lab-range.md) |

## Keeping it current

Update the diagram in the same pull request as any change to the parts or connections. It is written in Mermaid, a text format that GitHub draws as a picture, so changes show up in review like code. It is also checked at each monthly review.
