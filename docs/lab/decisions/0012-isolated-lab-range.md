# 0012. Build the test range on a separate machine

- **Status:** Accepted, not built yet
- **Date:** 2026-12-15
- **Source:** Vigil Lab build plan, Phase 3

## Why it came up

Test attacks and malware need somewhere to run that cannot reach the home network or the SOC itself.

## Decision

Use a dedicated machine running Proxmox VE directly on the hardware. OPNsense separates a test network, which may only send Wazuh agent traffic out, from a detonation network with no route out.

## Ruled out

- **Virtual machines on an existing desktop system:** less memory for the guests, and lab traffic would touch a daily-use system.
- **VLANs on the home network:** it needs network equipment the lab does not have.

## What follows from it

- The lab networks exist only inside that one machine.
- Memory is limited, so the test and detonation machines run one set at a time.
- This phase is deferred. The [lab diagram](../architecture.md) lists it as planned.
