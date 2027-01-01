# Decision log

Short records of what was chosen for the lab, why, and what was ruled out. Read them before changing how the lab is built, so an old argument is not repeated by accident. What the lab looks like today is in the [lab diagram](../architecture.md).

| No. | Decision | Status | Date |
| --- | --- | --- | --- |
| [0001](0001-build-on-vigil.md) | Build on Vigil instead of a custom pipeline | Accepted | 2026-12-08 |
| [0002](0002-human-approval.md) | A person approves every action | Accepted | 2026-12-15 |
| [0003](0003-measured-trust.md) | Trust the AI by measurement, not by its own confidence | Accepted | 2026-12-15 |
| [0004](0004-any-model-provider.md) | Local model by default, any provider by configuration | Accepted | 2026-12-15 |
| [0005](0005-vigil-in-wsl2.md) | Run Vigil in WSL2 on a pinned release | Accepted | 2026-12-16 |
| [0006](0006-alert-intake.md) | Read alerts from the Wazuh indexer, level 7 and up | Accepted | 2026-12-16, filter added 2026-12-30 |
| [0007](0007-detections-as-code.md) | Write detections as code, shadow first | Accepted | 2026-12-29 |
| [0008](0008-pull-based-deploy.md) | The lab pulls rule deploys, GitHub never connects in | Accepted | 2026-12-29 |
| [0009](0009-rule-id-ranges.md) | Give each source of Wazuh rules its own ID range | Accepted | 2026-12-30 |
| [0010](0010-outranking-stock-rules.md) | Let our rules answer before weak stock rules | Accepted | 2026-12-30 |
| [0011](0011-retire-shuffle-and-iris.md) | Retire Shuffle and DFIR-IRIS | Accepted | 2026-12-16 (IRIS), 2026-12-30 (Shuffle) |
| [0012](0012-isolated-lab-range.md) | Build the test range on a separate machine | Accepted, not built yet | 2026-12-15 |
| [0013](0013-evidence-standard.md) | Collect evidence under RFC 3227 and NIST SP 800-86 | Accepted, not built yet | 2026-12-30 |
| [0014](0014-public-repo-privacy.md) | Keep private details out of this repository | Accepted | 2026-12-16 |

Records 0001 to 0014 were written on 2026-12-31 from project notes, the build plan and merged pull requests. Dates are when the decision was made or merged.

## Add a record

Write one when a choice would be hard to reverse, changes how the parts connect, or is likely to be questioned later. Routine rule changes and bug fixes only need their pull request.

1. Copy [template.md](template.md) to the next number, for example `0015-short-name.md`.
2. Keep it to one page and add it to the table above.
3. If the parts or connections change, update the [lab diagram](../architecture.md) in the same pull request.

**Statuses:** *Proposed* (not agreed yet), *Accepted*, *Superseded by* a later record, *Retired*. Don't rewrite an old decision when it changes. Write a new record, and mark the old one as superseded with a link.

This repository is public, so follow [0014](0014-public-repo-privacy.md).

## Monthly check

At the monthly review:

- [ ] Every decision made since the last review that needs a record has one.
- [ ] Each *Accepted* record is still true, and each *Proposed* one is decided or still open on purpose.
- [ ] The lab diagram matches what is running, and its "last checked" date is updated.
