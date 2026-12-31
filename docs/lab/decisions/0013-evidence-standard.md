# 0013. Collect evidence under RFC 3227 and NIST SP 800-86

- **Status:** Accepted, not built yet
- **Date:** 2026-12-30 (proposed 2026-12-15)
- **Source:** Vigil Lab build plan, Phase 2

## Why it came up

Evidence is only useful if someone else can trust it. That means showing how it was collected, and that nobody changed it afterwards. Published guidance gives the lab a fixed method that other people can check.

## Decision

Follow two public guides:

- **[RFC 3227](https://www.rfc-editor.org/rfc/rfc3227.html)** (2002) covers collecting and storing evidence: what to take first, what to avoid, and how to record who handled it.
- **[NIST SP 800-86](https://csrc.nist.gov/publications/detail/sp/800-86/final)** (2006) covers the whole job in four steps: collect, examine, analyze, report.

## What it means in practice

1. **Take what disappears first.** Memory, network connections and running processes are gone after a restart. Files on disk are still there tomorrow. So collect in that order, and don't shut the machine down before you finish.
2. **Collect first, analyze later.** Looking around on a live machine changes it. Take the data, then study a copy and never the original.
3. **Bring your own tools.** An attacker may have changed the programs on the machine, so don't rely on them.
4. **Hash every file when you collect it.** A SHA-256 hash is a fingerprint of the file. If the hash still matches later, the file has not changed.
5. **Write down who, what, when and how.** Record the person or AI agent, the tool and its version, the machine, and the time in UTC. Add a line each time the evidence moves or someone works on it. This record is the chain of custody.
6. **Keep the original where it can't be edited.** Limit who can read it, and make sure any access shows.
7. **Report facts and conclusions separately.** Say what was found, how, what it means, and what is still unknown.

**Example:** Vigil flags a suspicious program on a Windows machine. You approve a collection. Memory is taken first, then connections and processes, then the file and the event logs. Each item is hashed and added to the case with a custody line. The analysis runs on copies, and the report points to the hashes.

AI test runs follow the same habit: keep the alert the AI saw, the settings, its answer and the time, so the result can be checked or repeated.

## Ruled out

- **No named standard:** nobody could check the method against anything.
- **Full disk images by default:** RFC 3227 recommends a complete copy of the disk. The lab skips it on purpose, because it is slow, large and rarely needed at this scale. Make one when an exercise calls for it, and say in the report when there isn't one.

## What follows from it

- Vigil already hashes evidence files and keeps custody entries. Automated collection and write-once storage still have to be built in Phase 2.
- Velociraptor is the planned collection tool.
- The storage tool has to be chosen again. The plan named MinIO, but its [open-source repository](https://github.com/minio/minio) now says it is no longer maintained.
- Both guides are old and don't cover cloud services or AI systems. Add a record if the lab needs more than they offer.
