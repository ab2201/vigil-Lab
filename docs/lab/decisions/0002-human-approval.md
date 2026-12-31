# 0002. A person approves every action

- **Status:** Accepted
- **Date:** 2026-12-15
- **Source:** Vigil Lab build plan; [PR #1](https://github.com/ab2201/vigil-lab/pull/1)

## Why it came up

The AI reads text that attackers can write, and it is sometimes wrong while sounding sure.

## Decision

The AI proposes. A person approves anything that touches a host, an account or an outside service. Closing alerts automatically is off for every alert type.

## Ruled out

- **Automatic response above a confidence score:** a score is not trusted until it is measured, see [0003](0003-measured-trust.md).

## What follows from it

- Automatic closing can be allowed later, one alert type at a time, once that type has a measured record.
- Response actions stay behind approval even then.
